// Package model defines the core data types exchanged between the capture
// layer, the engine, the store, the API and the addon adapters.
package model

import (
	"time"
)

// Header is a single header field. Order and duplicates are preserved.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Headers is an ordered list of header fields.
type Headers []Header

// Get returns the first value for name (case-insensitive).
func (h Headers) Get(name string) string {
	for _, f := range h {
		if equalFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// Set replaces the first value for name, or appends it.
func (h *Headers) Set(name, value string) {
	for i := range *h {
		if equalFold((*h)[i].Name, name) {
			(*h)[i].Value = value
			return
		}
	}
	*h = append(*h, Header{Name: name, Value: value})
}

// Del removes every field with the given name.
func (h *Headers) Del(name string) {
	out := (*h)[:0]
	for _, f := range *h {
		if !equalFold(f.Name, name) {
			out = append(out, f)
		}
	}
	*h = out
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// Outcome values, mirroring the vocabulary of the original tool.
const (
	OutcomePending      = "pending"
	OutcomeComplete     = "complete"
	OutcomeNoResponse   = "no_response"
	OutcomeShortBody    = "short_body"
	OutcomeStreamClosed = "stream_closed"
	OutcomeError        = "error"
	OutcomeObserved     = "observed" // seen by the driver, body not available
)

// Flow is one request/response exchange (or a tunnel / stream).
type Flow struct {
	ID       string `json:"id"`
	ClientID int64  `json:"clientId"` // Stream grid counter
	ServerID int64  `json:"serverId"` // Server grid counter

	Protocol string `json:"protocol"` // http | https | ws | wss | tcp
	Scheme   string `json:"scheme"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	Query    string `json:"query"`

	Status     int    `json:"status"`
	StatusText string `json:"statusText"`

	RequestHeaders  Headers `json:"requestHeaders"`
	ResponseHeaders Headers `json:"responseHeaders"`

	// Bodies are not serialized in list responses; fetch them explicitly.
	RequestBody  []byte `json:"-"`
	ResponseBody []byte `json:"-"`

	ReqBodySize  int64  `json:"reqBodySize"`
	RespBodySize int64  `json:"respBodySize"`
	ContentType  string `json:"contentType"`
	Decoded      bool   `json:"decoded"` // body was transferred/decoded

	ProcessName string `json:"processName"`
	PID         int    `json:"pid"`
	ClientAddr  string `json:"clientAddr"`
	ServerAddr  string `json:"serverAddr"`

	StartedAt  time.Time `json:"startedAt"`
	DurationMs int64     `json:"durationMs"`

	HasHTTPError bool   `json:"hasHttpError"`
	HasConnError bool   `json:"hasConnectionError"`
	Outcome      string `json:"outcome"`
	Error        string `json:"error,omitempty"`

	IsWebSocket bool `json:"isWebsocket"`
	IsSSE       bool `json:"isSse"`
	IsTunnel    bool `json:"isTunnel"` // CONNECT without interception

	// Decrypted is false for traffic observed at the network layer that could
	// not be decrypted (TLS pinning, QUIC, keyless). Observed marks a flow seen
	// by the driver for which no body is available.
	Decrypted bool `json:"decrypted"`
	Observed  bool `json:"observed"`

	// body fetch helpers
	ReqTruncated  bool `json:"reqTruncated"`
	RespTruncated bool `json:"respTruncated"`

	// WebSocket / SSE message log; payloads are fetched separately.
	Messages     []Message `json:"messages,omitempty"`
	MessageCount int       `json:"messageCount,omitempty"`
}

// Message is one WebSocket frame (or SSE event) belonging to a flow.
type Message struct {
	Direction string    `json:"direction"` // client | server
	Opcode    string    `json:"opcode"`    // text | binary | ping | pong | close
	Time      time.Time `json:"time"`
	Size      int       `json:"size"`
	Payload   []byte    `json:"-"`
}

// ApplyStatusFlags derives HasHTTPError from the status code.
func (f *Flow) ApplyStatusFlags() {
	if f.Status >= 400 {
		f.HasHTTPError = true
	}
}
