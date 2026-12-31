//go:build !windows

package control

import "os"

func replaceStateFile(from, to string) error {
	return os.Rename(from, to)
}
