//go:build !windows

package verify

// bindToKillJob does nothing on non-Windows systems: there the browser is backstopped by
// mechanisms such as chromedp's Pdeathsig.
func bindToKillJob(pid int) error { return nil }
