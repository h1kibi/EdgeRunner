//go:build !windows

package server

// refreshHostPATH is a Windows-only compatibility step: Unix shells and service
// managers already provide the effective PATH through the process environment.
func refreshHostPATH() {}
