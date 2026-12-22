// Package web embeds the static frontend dashboard assets served by vauban-server.
package web

import "embed"

// StaticFS holds the embedded dashboard assets under static/.
//
//go:embed static
var StaticFS embed.FS
