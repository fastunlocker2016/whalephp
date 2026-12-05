package frontend

import "embed"

// Assets contains the built Svelte frontend distribution served by Wails.
//
//go:embed all:dist
var Assets embed.FS
