package verify

// SetOverlapLowPriority lowers the scheduling priority of the browser process tree to
// "below normal" for as long as parallel DOM and the crawl overlap, and restores it after the
// crawl ends (or when parallel DOM stops). Outside Windows it is a no-op; failures are always
// silent (only one line of process information is recorded): the priority is no more than a
// nicety that makes the machine run more smoothly, it does not affect the scan result.
//
// For the implementation see lowprio_windows.go: lowering only -- process by process, only what
// is above "below normal" is dropped to "below normal" (the background processes Chrome itself
// puts at IDLE are left alone, no process is ever raised), the original priority class of every
// process is recorded, and on restore it is set back exactly as it was.
func (b *Browser) SetOverlapLowPriority(on bool) {
	b.prio.set(b.pool.currentPID(), on, b.Log)
}
