//go:build !windows

package verify

// prioCtl 在非 Windows 系统上什么都不做。
type prioCtl struct{}

func (c *prioCtl) set(pid int, on bool, logf func(string, ...any)) {}
func (c *prioCtl) onNewGen(pid int)                                {}
func (c *prioCtl) close()                                          {}
