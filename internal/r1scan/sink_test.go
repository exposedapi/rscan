package r1scan

import (
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// nopSink 是一个什么都不做的 engine.Sink, 测试里当作被包装的真实输出端。
type nopSink struct{}

func (nopSink) Log(string, ...any)                     {}
func (nopSink) Verbose(string, ...any)                 {}
func (nopSink) CrawlProgress(int, int, string, string) {}
func (nopSink) ScanProgress(scanner.Event)             {}
func (nopSink) Finding(*model.Finding, int)            {}
