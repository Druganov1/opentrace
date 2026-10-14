//go:build windows

package capture

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"otrace/internal/driver"
	"otrace/internal/engine"
	"otrace/internal/model"
	"otrace/internal/procinfo"
)

// Driver is the proxy-less WFP capture backend. It observes every TCP/UDP flow
// on the machine through the OpenTrace driver and attributes each flow to its
// owning process.
//
// In observe mode it is read-only. In redirect mode the driver rewrites matching
// TCP flows to a dedicated loopback port this process owns, so no other service
// can conflict with it; the engine terminates TLS with the local root CA and
// forwards to the real server, making request and response bodies visible.
type Driver struct {
	eng  *engine.Engine
	dev  *driver.Device
	stop chan struct{}

	mu   sync.Mutex
	seen map[string]bool

	redirect  bool
	ports     []uint16 // destination ports to intercept
	filterPID uint32   // 0 = every process
	localPort uint16   // loopback port the engine listens on
	listeners []net.Listener
	proc      *Proxy

	// Destinations whose clients rejected our certificate. Those are passed
	// through untouched from then on, so an app that will not trust the CA keeps
	// working instead of breaking.
	noMITM map[string]bool
}

// NewDriver builds the driver backend. When redirect is true, matching TCP flows
// on the given ports are redirected to localPort in this process; filterPID
// limits that to one process (0 = every process).
func NewDriver(eng *engine.Engine, redirect bool, ports []uint16, filterPID uint32, localPort uint16) *Driver {
	return &Driver{
		eng: eng, seen: map[string]bool{}, noMITM: map[string]bool{},
		redirect: redirect, ports: ports, filterPID: filterPID, localPort: localPort,
	}
}

func (d *Driver) skipMITM(dst string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.noMITM[dst]
}

func (d *Driver) markNoMITM(dst string) {
	d.mu.Lock()
	d.noMITM[dst] = true
	d.mu.Unlock()
}

// Description implements Backend.
func (d *Driver) Description() string {
	if d.redirect {
		return fmt.Sprintf("driver \\\\.\\OTrace (WFP, proxy-less, intercepting %v via 127.0.0.1:%d)", d.ports, d.localPort)
	}
	return `driver \\.\OTrace (WFP, proxy-less, observe mode)`
}

// Start opens the control device and begins capturing.
func (d *Driver) Start() error {
	dev, err := driver.Open()
	if err != nil {
		return err
	}
	d.dev = dev

	if d.redirect {
		d.proc = newProcessor(d.eng)
		if err := d.startRedirect(); err != nil {
			_ = dev.Close()
			return err
		}
		cfg := driver.RedirectConfig{
			Enabled:   true,
			TargetPID: uint32(os.Getpid()),
			FilterPID: d.filterPID,
			LocalPort: d.localPort,
			Ports:     d.ports,
		}
		if err := dev.SetRedirect(cfg); err != nil {
			log.Printf("otrace: driver redirect: %v", err)
		}
	} else {
		_ = dev.SetMode(driver.ModeObserve)
	}

	d.stop = make(chan struct{})
	go d.loop()
	return nil
}

// Stop disables redirection, closes listeners and the device.
func (d *Driver) Stop() error {
	if d.stop != nil {
		close(d.stop)
		d.stop = nil
	}
	if d.redirect && d.dev != nil {
		if info, err := d.dev.Info(); err == nil {
			log.Printf("redirect counters: ports=%d ops=%d applied=%d failed=%d lastStatus=0x%08x stage=%d",
				info.RedirectPorts, info.RedirectOps, info.RedirectApplied,
				info.RedirectFailed, info.RedirectLastStatus, info.RedirectFailStage)
		}
		_ = d.dev.SetRedirect(driver.RedirectConfig{Enabled: false})
	}
	for _, ln := range d.listeners {
		_ = ln.Close()
	}
	d.listeners = nil
	if d.dev != nil {
		return d.dev.Close()
	}
	return nil
}

// ---- observation ----

func (d *Driver) loop() {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			for {
				flows, err := d.dev.ReadFlows(4096)
				if err != nil {
					break
				}
				for _, f := range flows {
					d.emit(f)
				}
				if len(flows) < 4096 {
					break
				}
			}
		}
	}
}

func (d *Driver) emit(df driver.Flow) {
	// In redirect mode the engine records the real exchange for intercepted
	// flows, so keep the raw observation but mark it undecrypted.
	key := fmt.Sprintf("%s|%s|%d|%d|%d", df.ProtocolName(), df.RemoteIP(), df.RemotePort, df.ProcessID, df.LocalPort)
	d.mu.Lock()
	if d.seen[key] {
		d.mu.Unlock()
		return
	}
	d.seen[key] = true
	d.mu.Unlock()

	scheme := ""
	switch df.RemotePort {
	case 443:
		scheme = "https"
	case 80:
		scheme = "http"
	}

	remote := fmt.Sprintf("%s:%d", df.RemoteIP(), df.RemotePort)
	local := fmt.Sprintf("%s:%d", df.LocalIP(), df.LocalPort)

	f := &model.Flow{
		Protocol:    df.ProtocolName(),
		Scheme:      scheme,
		Method:      strings.ToUpper(df.ProtocolName()),
		URL:         remote,
		Host:        df.RemoteIP().String(),
		ServerAddr:  remote,
		ClientAddr:  local,
		ProcessName: procinfo.NameOf(int(df.ProcessID)),
		PID:         int(df.ProcessID),
		StartedAt:   time.Now(),
		Observed:    true,
		Decrypted:   false,
		IsTunnel:    scheme == "",
		Outcome:     model.OutcomeObserved,
	}
	d.eng.Begin(f)
	d.eng.Finish(f)
}

// ---- redirect ----

func (d *Driver) startRedirect() error {
	addr := fmt.Sprintf("127.0.0.1:%d", d.localPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("redirect listener %s: %w", addr, err)
	}
	d.listeners = append(d.listeners, ln)
	go d.acceptLoop(ln)
	return nil
}

func (d *Driver) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go d.serveTransparent(conn)
	}
}

// peekConn lets the TLS server read bytes already buffered for peeking.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// serveTransparent handles one connection the driver redirected to us. The
// original destination is recovered from the driver, then TLS is detected from
// the first byte so any intercepted port works.
func (d *Driver) serveTransparent(conn net.Conn) {
	defer conn.Close()

	ci := clientFor(conn.RemoteAddr().String())
	orig := d.originalDst(conn)

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	if first[0] == 0x16 { // TLS handshake record
		if d.skipMITM(orig) {
			d.blindTunnel(conn, br, orig, ci)
			return
		}
		pc := &peekConn{Conn: conn, r: br}
		tlsConn := tls.Server(pc, d.eng.CA().TLSConfig())
		if err := tlsConn.Handshake(); err != nil {
			// The client would not accept our certificate (its own trust store,
			// or pinning). Never leave it broken: pass this destination through
			// untouched from now on.
			log.Printf("redirect: %s rejected our certificate: %v; passing it through undecrypted from now on", orig, err)
			d.markNoMITM(orig)
			return
		}
		host := tlsConn.ConnectionState().ServerName
		log.Printf("redirect: tls %s -> %s (sni %q)", conn.RemoteAddr(), orig, host)
		if host == "" {
			return
		}
		d.serveRequests(tlsConn, host, "https", ci, orig)
		return
	}

	log.Printf("redirect: plain http %s -> %s", conn.RemoteAddr(), orig)
	d.serveRequests(&peekConn{Conn: conn, r: br}, "", "http", ci, orig)
}

// originalDst asks the driver where the client was really going.
func (d *Driver) originalDst(conn net.Conn) string {
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return ""
	}
	q := driver.DstQuery{ClientPort: uint16(ta.Port)}
	if ip4 := ta.IP.To4(); ip4 != nil {
		q.Family = 2
		copy(q.ClientAddr[:], ip4)
	} else {
		q.Family = 23
		copy(q.ClientAddr[:], ta.IP.To16())
	}
	if err := d.dev.OriginalDst(&q); err != nil || !q.Found {
		return ""
	}
	ip := net.IP(q.OrigAddr[:])
	if q.Family == 2 {
		ip = net.IPv4(q.OrigAddr[0], q.OrigAddr[1], q.OrigAddr[2], q.OrigAddr[3])
	}
	return fmt.Sprintf("%s:%d", ip, q.OrigPort)
}

// blindTunnel relays a flow to its real destination without decrypting it, so an
// app that rejects our certificate keeps working (just without bodies).
func (d *Driver) blindTunnel(conn net.Conn, br *bufio.Reader, orig string, ci clientInfo) {
	if orig == "" {
		return
	}
	upstream, err := net.DialTimeout("tcp", orig, 10*time.Second)
	if err != nil {
		log.Printf("tunnel: dial %s: %v", orig, err)
		return
	}
	defer upstream.Close()

	host, portStr, _ := net.SplitHostPort(orig)
	scheme := ""
	switch portStr {
	case "443", "8443":
		scheme = "https"
	case "80", "8080":
		scheme = "http"
	}

	f := &model.Flow{
		Protocol:    "tcp",
		Scheme:      scheme,
		Method:      "TUNNEL",
		URL:         orig,
		Host:        host,
		ServerAddr:  orig,
		ClientAddr:  ci.addr,
		ProcessName: ci.name,
		PID:         ci.pid,
		StartedAt:   time.Now(),
		IsTunnel:    true,
		Observed:    true,
		Decrypted:   false,
		Outcome:     model.OutcomePending,
	}
	d.eng.Begin(f)

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	<-done

	f.Outcome = model.OutcomeStreamClosed
	d.eng.Finish(f)
}

func (d *Driver) serveRequests(conn net.Conn, host, scheme string, ci clientInfo, orig string) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if host != "" {
			req.URL.Host = host
		} else {
			req.URL.Host = req.Host
		}
		req.URL.Scheme = scheme

		if isWebSocketUpgrade(req) {
			d.proc.handleWebSocket(conn, br, req, scheme, ci, orig)
			return
		}

		f, res := d.proc.process(req, scheme, ci)
		if f != nil && orig != "" {
			f.ServerAddr = orig
		}
		if err := writeRaw(conn, res); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}
