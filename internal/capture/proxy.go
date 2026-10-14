package capture

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"otrace/internal/engine"
	"otrace/internal/model"
	"otrace/internal/procinfo"
)

const maxBody = 16 << 20 // per side

// decodeBody decodes a transfer body for display. The raw bytes are still what
// is forwarded to the client; this only affects what is stored and shown.
func decodeBody(body []byte, contentEncoding string) ([]byte, bool) {
	if len(body) == 0 {
		return body, false
	}
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "gzip", "x-gzip":
		if r, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			defer r.Close()
			if out, err := io.ReadAll(io.LimitReader(r, maxBody)); err == nil {
				return out, true
			}
		}
	case "deflate":
		if out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(body)), maxBody)); err == nil {
			return out, true
		}
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			if out, err := io.ReadAll(io.LimitReader(zr, maxBody)); err == nil {
				return out, true
			}
		}
	}
	return body, false
}

// Proxy is an explicit HTTP proxy capture backend with optional HTTPS MITM.
type Proxy struct {
	eng  *engine.Engine
	addr string
	mitm bool
	tr   *http.Transport
	ln   net.Listener
	srv  *http.Server
}

// NewProxy builds a proxy backend bound to addr.
func NewProxy(eng *engine.Engine, addr string, mitm bool) *Proxy {
	return &Proxy{eng: eng, addr: addr, mitm: mitm, tr: newTransport()}
}

// newTransport returns the upstream transport used for every captured request.
func newTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          200,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
	}
}

// newProcessor returns a flow processor with no listener of its own. The
// transparent redirect backend supplies its own accepted connections and reuses
// the same capture/rules/round-trip pipeline.
func newProcessor(eng *engine.Engine) *Proxy {
	return &Proxy{eng: eng, tr: newTransport()}
}

// Description implements Backend.
func (p *Proxy) Description() string {
	if p.mitm {
		return fmt.Sprintf("proxy %s (HTTPS interception on)", p.Addr())
	}
	return fmt.Sprintf("proxy %s (HTTPS passthrough)", p.Addr())
}

// Start begins listening.
func (p *Proxy) Start() error {
	ln, err := net.Listen("tcp", p.addr)
	if err != nil {
		return err
	}
	p.ln = ln
	p.srv = &http.Server{
		Handler:  http.HandlerFunc(p.handle),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = p.srv.Serve(ln) }()
	return nil
}

// Stop closes the listener.
func (p *Proxy) Stop() error {
	if p.srv != nil {
		return p.srv.Close()
	}
	return nil
}

// Addr returns the bound address.
func (p *Proxy) Addr() string {
	if p.ln != nil {
		return p.ln.Addr().String()
	}
	return p.addr
}

type clientInfo struct {
	pid  int
	name string
	addr string
}

type result struct {
	status  int
	headers model.Headers
	body    []byte
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if !p.eng.Capturing() {
		p.passthrough(w, r)
		return
	}
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "otrace: expected an absolute-form proxy request", http.StatusBadRequest)
		return
	}
	ci := clientFor(r.RemoteAddr)
	scheme := r.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}

	if isWebSocketUpgrade(r) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, brw, err := hj.Hijack(); err == nil {
				p.handleWebSocket(conn, brw.Reader, r, scheme, ci, "")
				return
			}
		}
	}

	_, res := p.process(r, scheme, ci)
	writeHTTP(w, res)
}

func (p *Proxy) passthrough(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "otrace: capture is off and request is not proxy-form", http.StatusBadGateway)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	stripHopByHop(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "otrace: hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Time{})

	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	host = withDefaultPort(host, "443")
	ci := clientFor(r.RemoteAddr)

	if !p.mitm || !p.eng.Capturing() {
		p.tunnel(conn, host, ci, r)
		return
	}

	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	tlsConn := tls.Server(conn, p.eng.CA().TLSConfig())
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		req.URL.Host = host
		if isWebSocketUpgrade(req) {
			p.handleWebSocket(tlsConn, br, req, "https", ci, host)
			return
		}
		_, res := p.process(req, "https", ci)
		if err := writeRaw(tlsConn, res); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

// tunnel relays a CONNECT blindly (no interception) and records a meta flow.
func (p *Proxy) tunnel(client net.Conn, host string, ci clientInfo, r *http.Request) {
	f := &model.Flow{
		Protocol: "tcp", Scheme: "https", Method: "CONNECT",
		URL: host, Host: hostOnly(host),
		ProcessName: ci.name, PID: ci.pid, ClientAddr: ci.addr,
		IsTunnel: true, StartedAt: time.Now(),
	}
	if p.eng.Capturing() {
		p.eng.Begin(f)
	}
	upstream, err := net.DialTimeout("tcp", host, 15*time.Second)
	if err != nil {
		if p.eng.Capturing() {
			p.eng.Fail(f, err)
		}
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upstream.Close()
	if p.eng.Capturing() {
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	}
	done := make(chan struct{}, 1)
	go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	if p.eng.Capturing() {
		f.Outcome = model.OutcomeStreamClosed
		p.eng.Finish(f)
	}
}

// process performs capture, rules, interception and the upstream round trip.
// The returned flow is already finished and stored.
func (p *Proxy) process(req *http.Request, scheme string, ci clientInfo) (*model.Flow, result) {
	body, reqTrunc := readBody(req.Body)

	f := &model.Flow{
		Protocol:       scheme,
		Scheme:         scheme,
		Method:         req.Method,
		URL:            req.URL.String(),
		Host:           firstNonEmpty(req.URL.Host, req.Host, hostOnly(req.Host)),
		Path:           req.URL.Path,
		Query:          req.URL.RawQuery,
		RequestHeaders: toModelHeaders(req.Header),
		RequestBody:    body,
		ReqBodySize:    int64(len(body)),
		ReqTruncated:   reqTrunc,
		ProcessName:    ci.name,
		PID:            ci.pid,
		ClientAddr:     ci.addr,
		StartedAt:      time.Now(),
	}
	f.Host = hostOnly(f.Host)
	if strings.Contains(strings.ToLower(req.Header.Get("Upgrade")), "websocket") {
		f.IsWebSocket = true
		f.Protocol = strings.Replace(scheme, "http", "ws", 1)
	}
	p.eng.Begin(f)

	if action, synth := p.eng.DecideRequest(f); action == engine.ActionDrop {
		p.eng.Finish(f)
		return f, result{http.StatusForbidden, plainHeaders(), []byte("otrace: dropped by rule")}
	} else if action == engine.ActionRespond {
		p.eng.Finish(f)
		return f, result{synth.Status, synth.Headers, synth.Body}
	}

	outReq, err := p.buildOutbound(req, f, scheme)
	if err != nil {
		p.eng.Fail(f, err)
		return f, result{http.StatusBadGateway, plainHeaders(), []byte(err.Error())}
	}
	resp, err := p.tr.RoundTrip(outReq)
	if err != nil {
		p.eng.Fail(f, err)
		return f, result{http.StatusBadGateway, plainHeaders(), []byte(err.Error())}
	}
	defer resp.Body.Close()

	f.Status = resp.StatusCode
	f.StatusText = resp.Status
	f.ResponseHeaders = toModelHeaders(resp.Header)
	respBody, respTrunc := readBody(resp.Body)
	f.ResponseBody = respBody
	f.RespBodySize = int64(len(respBody))
	f.RespTruncated = respTrunc
	// Keep the wire bytes for forwarding; store a decoded copy for display.
	wire := respBody
	display := f.ResponseBody
	if decoded, ok := decodeBody(respBody, resp.Header.Get("Content-Encoding")); ok {
		f.ResponseBody = decoded
		display = decoded
		f.Decoded = true
	}
	detectStream(f, resp.Header)
	if respTrunc {
		f.Outcome = model.OutcomeShortBody
	} else {
		f.Outcome = model.OutcomeComplete
	}

	action, synth := p.eng.DecideResponse(f)
	switch action {
	case engine.ActionDrop:
		p.eng.Finish(f)
		return f, result{http.StatusForbidden, plainHeaders(), []byte("otrace: dropped by rule")}
	case engine.ActionRespond:
		p.eng.Finish(f)
		return f, result{synth.Status, synth.Headers, synth.Body}
	}
	p.eng.Finish(f)

	hdrs := stripHop(f.ResponseHeaders)
	if !bytes.Equal(f.ResponseBody, display) {
		// An addon replaced the body: send the replacement as-is.
		wire = f.ResponseBody
		hdrs.Del("Content-Encoding")
	}
	hdrs.Set("Content-Length", strconv.Itoa(len(wire)))
	return f, result{f.Status, hdrs, wire}
}

func (p *Proxy) buildOutbound(req *http.Request, f *model.Flow, scheme string) (*http.Request, error) {
	u := *req.URL
	if u.Scheme == "" {
		u.Scheme = scheme
	}
	if u.Host == "" {
		u.Host = f.Host
	}
	if !strings.Contains(u.Host, ":") {
		if scheme == "https" {
			u.Host = withDefaultPort(u.Host, "443")
		} else {
			u.Host = withDefaultPort(u.Host, "80")
		}
	}
	out, err := http.NewRequest(req.Method, u.String(), bytes.NewReader(f.RequestBody))
	if err != nil {
		return nil, err
	}
	out.Header = toHTTPHeader(f.RequestHeaders)
	stripHopByHop(out.Header)
	out.Host = u.Host
	out.ContentLength = int64(len(f.RequestBody))
	return out, nil
}

func clientFor(remoteAddr string) clientInfo {
	ci := clientInfo{addr: remoteAddr}
	if a, err := net.ResolveTCPAddr("tcp", remoteAddr); err == nil {
		ci.pid, ci.name = procinfo.Lookup(a)
	}
	return ci
}

func detectStream(f *model.Flow, respHeader http.Header) {
	ct := strings.ToLower(respHeader.Get("Content-Type"))
	f.ContentType = respHeader.Get("Content-Type")
	if f.Status == http.StatusSwitchingProtocols {
		f.IsWebSocket = true
	}
	if strings.HasPrefix(ct, "text/event-stream") {
		f.IsSSE = true
	}
}

func readBody(rc io.ReadCloser) ([]byte, bool) {
	if rc == nil {
		return nil, false
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxBody+1))
	if err != nil {
		return b, false
	}
	if len(b) > maxBody {
		return b[:maxBody], true
	}
	return b, false
}

func plainHeaders() model.Headers {
	return model.Headers{{Name: "Content-Type", Value: "text/plain; charset=utf-8"}}
}

func stripHop(h model.Headers) model.Headers {
	out := make(model.Headers, 0, len(h))
	for _, f := range h {
		if hopByHop[strings.ToLower(f.Name)] {
			continue
		}
		if strings.EqualFold(f.Name, "Content-Length") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func writeHTTP(w http.ResponseWriter, res result) {
	dst := w.Header()
	for _, h := range res.headers {
		if strings.EqualFold(h.Name, "Content-Length") {
			continue
		}
		dst.Add(h.Name, h.Value)
	}
	if res.status == 0 {
		res.status = http.StatusOK
	}
	dst.Set("Content-Length", strconv.Itoa(len(res.body)))
	w.WriteHeader(res.status)
	_, _ = w.Write(res.body)
}

func writeRaw(conn io.Writer, res result) error {
	status := res.status
	if status == 0 {
		status = http.StatusOK
	}
	hdr := toHTTPHeader(res.headers)
	hdr.Set("Content-Length", strconv.Itoa(len(res.body)))
	resp := &http.Response{
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(res.body)),
		ContentLength: int64(len(res.body)),
	}
	return resp.Write(conn)
}
