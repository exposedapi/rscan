package verify

// SetOverlapLowPriority 在并行 DOM 与抓取重叠期间把浏览器进程树的调度优先级降到"低于正常",
// 抓取结束后 (或并行 DOM 停止时) 恢复。Windows 之外是空操作; 失败一律静默 (只记一行过程信息):
// 优先级只是让机器更顺畅的锦上添花, 不影响扫描结果。
//
// 实现见 lowprio_windows.go: 纯降低 —— 逐个进程只把"高于低于正常"的降到"低于正常" (Chrome 自己放在
// IDLE 的后台进程不动, 绝不抬高任何进程), 记下每个进程原来的优先级类, 恢复时原样设回。
func (b *Browser) SetOverlapLowPriority(on bool) {
	b.prio.set(b.pool.currentPID(), on, b.Log)
}
