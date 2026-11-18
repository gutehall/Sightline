// Package schemas embeds the JSON Schemas so the binary validates input without reading the disk.
package schemas

import "embed"

// FS holds common, graph, verdict, and rules schemas.
//
//go:embed *.schema.json
var FS embed.FS
