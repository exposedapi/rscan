//go:build !windows

package verify

import (
	"errors"
	"syscall"
)

// pidAlive 判断一个进程号对应的进程是否还活着。
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
