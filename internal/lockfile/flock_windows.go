//go:build windows

package lockfile

import "os"

// Windows builds fall back to in-process locking only.
func flock(f *os.File) error            { return nil }
func tryFlock(f *os.File) (bool, error) { return true, nil }
func funlock(f *os.File)                {}
