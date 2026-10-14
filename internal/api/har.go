package api

import (
	"encoding/base64"
	"net/http"
	"strings"

	"otrace/internal/model"
	"otrace/internal/store"
)

// har exports the session as a HAR 1.2 document.
func (s *Server) har(w http.ResponseWriter, r *http.Request) {
	flows, _ := s.eng.Store().List(store.Filter{Limit: 1 << 30})
	store.SortByStarted(flows)
	entries := make([]map[string]any, 0, len(flows))
	for _, f := range flows {
		entries = append(entries, harEntry(f))
	}
	doc := map[string]any{
		"log": map[string]any{
			"version": "1.2",
			"creator": map[string]any{"name": "OpenTrace", "version": "0.1.0"},
			"entries": entries,
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=otrace-session.har")
	writeJSON(w, 200, doc)
}

func harEntry(f *model.Flow) map[string]any {
	url := f.URL
	if !strings.Contains(url, "://") {
		url = f.Scheme + "://" + f.Host + f.Path
		if f.Query != "" {
			url += "?" + f.Query
		}
	}
	reqBody := ""
	if len(f.RequestBody) > 0 {
		reqBody = base64.StdEncoding.EncodeToString(f.RequestBody)
	}
	respBody := base64.StdEncoding.EncodeToString(f.ResponseBody)
	return map[string]any{
		"startedDateTime": f.StartedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		"time":            f.DurationMs,
		"request": map[string]any{
			"method":      f.Method,
			"url":         url,
			"httpVersion": "HTTP/1.1",
			"headers":     harHeaders(f.RequestHeaders),
			"queryString": harQuery(f.Query),
			"cookies":     []any{},
			"headersSize": -1,
			"bodySize":    len(f.RequestBody),
			"postData": map[string]any{
				"mimeType": f.RequestHeaders.Get("Content-Type"),
				"text":     reqBody,
				"encoding": "base64",
			},
		},
		"response": map[string]any{
			"status":      f.Status,
			"statusText":  f.StatusText,
			"httpVersion": "HTTP/1.1",
			"headers":     harHeaders(f.ResponseHeaders),
			"cookies":     []any{},
			"content": map[string]any{
				"size":     len(f.ResponseBody),
				"mimeType": f.ContentType,
				"text":     respBody,
				"encoding": "base64",
			},
			"redirectURL": "",
			"headersSize": -1,
			"bodySize":    len(f.ResponseBody),
		},
		"cache":           map[string]any{},
		"timings":         map[string]any{"send": 0, "wait": f.DurationMs, "receive": 0},
		"serverIPAddress": f.ServerAddr,
		"comment":         commentary(f),
	}
}

func harHeaders(h model.Headers) []map[string]string {
	out := make([]map[string]string, 0, len(h))
	for _, f := range h {
		out = append(out, map[string]string{"name": f.Name, "value": f.Value})
	}
	return out
}

func harQuery(q string) []map[string]string {
	out := []map[string]string{}
	for _, pair := range strings.Split(q, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		out = append(out, map[string]string{"name": k, "value": v})
	}
	return out
}

func commentary(f *model.Flow) string {
	parts := []string{}
	if f.ProcessName != "" {
		parts = append(parts, "process="+f.ProcessName)
	}
	if f.IsWebSocket {
		parts = append(parts, "websocket")
	}
	if f.IsSSE {
		parts = append(parts, "sse")
	}
	if f.IsTunnel {
		parts = append(parts, "tunnel")
	}
	if f.Error != "" {
		parts = append(parts, "error="+f.Error)
	}
	return strings.Join(parts, " ")
}
