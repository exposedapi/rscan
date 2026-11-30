//go:build !windows

package verify

// bindToKillJob 在非 Windows 系统上什么都不做: 那里浏览器由 chromedp 的 Pdeathsig 等机制兜底。
func bindToKillJob(pid int) error { return nil }
