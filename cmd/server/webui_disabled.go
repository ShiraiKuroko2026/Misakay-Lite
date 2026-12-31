//go:build !webui

package main

import "net/http"

func withWebUI(api http.Handler) (http.Handler, error) {
	return api, nil
}
