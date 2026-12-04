//go:build windows

package server

func isMountPoint(dir string) bool { return true }
