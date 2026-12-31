//go:build webui

package web

import (
	"embed"
	"io/fs"
)

//go:embed dist/index.html dist/assets
var files embed.FS

func Files() (fs.FS, error) {
	return fs.Sub(files, "dist")
}
