// The page is built by the build workflow (npm ci; vite build into dist/), not generated.

// Package webui embeds the app's built page (dist/).
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var embedded embed.FS

// Assets returns the built page rooted at dist/, or nil when the page was not built: an
// unbuilt tree holds only dist/.gitkeep, which still compiles.
func Assets() (fs.FS, error) {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		return nil, err
	}
	// An unbuilt page is not an error: the server runs with its API only.
	if _, statErr := fs.Stat(sub, "index.html"); statErr != nil {
		return nil, nil //nolint:nilerr // an unbuilt page is not an error
	}
	return sub, nil
}
