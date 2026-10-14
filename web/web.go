// Package webui embeds the OpenTrace web interface.
package webui

import "embed"

// FS holds the static assets served at /.
//
//go:embed index.html app.js style.css
var FS embed.FS
