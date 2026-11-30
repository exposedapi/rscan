//go:build !windows

package verify

import (
	"errors"
	"syscall"
)

// pidAlive judges whether the process for a process id is still alive.
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
