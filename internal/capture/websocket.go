package capture

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"otrace/internal/model"
)

// maxWSMessages caps the frames retained per WebSocket flow.
const maxWSMessages = 500

// isWebSocketUpgrade reports whether req asks to upgrade to WebSocket.
func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket")
}

func wsOpName(op byte) string {
	switch op {
	case 0:
		return "continuation"
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	}
	return "unknown"
}

// relayWSFrame reads one frame from br, forwards it verbatim to dst, and hands
// the unmasked payload (up to maxBody) to record. Streaming the payload keeps
// memory bounded even for large frames.
func relayWSFrame(br *bufio.Reader, dst io.Writer, record func(op byte, payload []byte)) error {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return err
	}
	if _, err := dst.Write(h[:]); err != nil {
		return err
	}
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	n := int64(h[1] & 0x7f)

	switch n {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(br, e[:]); err != nil {
			return err
		}
		if _, err := dst.Write(e[:]); err != nil {
			return err
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(br, e[:]); err != nil {
			return err
		}
		if _, err := dst.Write(e[:]); err != nil {
			return err
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}

	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return err
		}
		if _, err := dst.Write(mask[:]); err != nil {
			return err
		}
	}

	var acc []byte
	remaining := n
	buf := make([]byte, 64*1024)
	for remaining > 0 {
		c := int64(len(buf))
		if c > remaining {
			c = remaining
		}
		if _, err := io.ReadFull(br, buf[:c]); err != nil {
			return err
		}
		if _, err := dst.Write(buf[:c]); err != nil {
			return err
		}
		if int64(len(acc)) < maxBody {
			acc = append(acc, buf[:c]...)
		}
		remaining -= c
	}
	if masked {
		for i := range acc {
			acc[i] ^= mask[i%4]
		}
	}
	record(op, acc)
	return nil
}

// handleWebSocket completes a WebSocket handshake against the real server and
// then relays frames, recording each message on the flow.
func (p *Proxy) handleWebSocket(client net.Conn, clientReader *bufio.Reader, req *http.Request, scheme string, ci clientInfo, orig string) {
	defer client.Close()

	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.URL.Scheme = scheme
	host := hostOnly(req.URL.Host)
	target := req.URL.Host
	if !strings.Contains(target, ":") {
		if scheme == "https" {
			target += ":443"
		} else {
			target += ":80"
		}
	}

	var upstream net.Conn
	var err error
	if scheme == "https" {
		upstream, err = tls.Dial("tcp", target, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		upstream, err = net.Dial("tcp", target)
	}
	if err != nil {
		log.Printf("ws: dial %s: %v", target, err)
		return
	}
	defer upstream.Close()

	f := &model.Flow{
		Protocol:       "ws",
		Scheme:         scheme,
		Method:         req.Method,
		URL:            req.URL.String(),
		Host:           host,
		Path:           req.URL.Path,
		Query:          req.URL.RawQuery,
		RequestHeaders: toModelHeaders(req.Header),
		ProcessName:    ci.name,
		PID:            ci.pid,
		ClientAddr:     ci.addr,
		ServerAddr:     orig,
		StartedAt:      time.Now(),
		IsWebSocket:    true,
		Decrypted:      true,
	}
	p.eng.Begin(f)

	if err := req.Write(upstream); err != nil {
		p.eng.Fail(f, err)
		return
	}

	upstreamReader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upstreamReader, req)
	if err != nil {
		p.eng.Fail(f, err)
		return
	}

	f.Status = resp.StatusCode
	f.StatusText = resp.Status
	f.ResponseHeaders = toModelHeaders(resp.Header)

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// Not a real upgrade: relay the ordinary response and finish.
		body, _ := readBody(resp.Body)
		f.ResponseBody = body
		f.RespBodySize = int64(len(body))
		f.Outcome = model.OutcomeComplete
		p.eng.Finish(f)
		hh := stripHop(f.ResponseHeaders)
		hh.Set("Content-Length", strconv.Itoa(len(body)))
		_ = writeRaw(client, result{resp.StatusCode, hh, body})
		return
	}

	// Send the 101 back to the client verbatim.
	if err := resp.Write(client); err != nil {
		p.eng.Fail(f, err)
		return
	}
	f.Outcome = model.OutcomePending

	var mu sync.Mutex
	record := func(dir string, op byte, payload []byte) {
		msg := model.Message{
			Direction: dir,
			Opcode:    wsOpName(op),
			Time:      time.Now(),
			Size:      len(payload),
			Payload:   append([]byte(nil), payload...),
		}
		mu.Lock()
		f.MessageCount++
		if len(f.Messages) < maxWSMessages {
			f.Messages = append(f.Messages, msg)
		}
		mu.Unlock()
	}

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			if err := relayWSFrame(clientReader, upstream, func(op byte, pl []byte) { record("client", op, pl) }); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			if err := relayWSFrame(upstreamReader, client, func(op byte, pl []byte) { record("server", op, pl) }); err != nil {
				return
			}
		}
	}()
	<-done

	f.Outcome = model.OutcomeStreamClosed
	p.eng.Finish(f)
}
