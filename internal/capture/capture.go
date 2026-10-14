// Package capture implements the traffic capture backends. M0 ships an
// explicit HTTP/HTTPS proxy backend that works on every platform. The
// transparent WinDivert backend and its redirect driver land in M1 behind
// the same Backend interface.
package capture

import (
	"net"
	"net/http"
	"sort"
	"strings"

	"otrace/internal/model"
)

// Backend is a capture source.
type Backend interface {
	Start() error
	Stop() error
	Description() string
}

// hopByHop headers are removed when relaying.
var hopByHop = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func toModelHeaders(h http.Header) model.Headers {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(model.Headers, 0, len(h))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, model.Header{Name: k, Value: v})
		}
	}
	return out
}

func toHTTPHeader(h model.Headers) http.Header {
	out := http.Header{}
	for _, f := range h {
		out.Add(f.Name, f.Value)
	}
	return out
}

func stripHopByHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for k := range hopByHop {
		h.Del(k)
	}
}

// hostOnly strips a trailing :port.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// withDefaultPort ensures a host:port form.
func withDefaultPort(host string, port string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if strings.HasPrefix(host, "[") {
		return host + ":" + port
	}
	return net.JoinHostPort(host, port)
}
