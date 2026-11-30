//go:build !windows

package verify

// prioCtl does nothing on non-Windows systems.
type prioCtl struct{}

func (c *prioCtl) set(pid int, on bool, logf func(string, ...any)) {}
func (c *prioCtl) onNewGen(pid int)                                {}
func (c *prioCtl) close()                                          {}
