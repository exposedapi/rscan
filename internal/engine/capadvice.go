package engine

import (
	"fmt"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/report"
)

// 可调上限 (见 crawler/capopts.go) 撞顶时的说明文字。
//
// 覆盖面板以前只会说"每个主机份额是固定的""上限 500", 可那几个数字根本调不了。
// 现在五个上限都有选项, 这里负责把"哪个选项卡住了、建议调到多少、调到多少会被什么压住"说成人话。
// 只读 CapAdvice 里已有的计数, 不发请求、不改变任何抓取结果。

// describeCaps 把使用者设置的上限写成一行, 只列非默认 (非 0) 的项。
func describeCaps(o crawler.CapOptions) string {
	var parts []string
	add := func(v int, label string) {
		if v > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", label, v))
		}
	}
	add(o.DeepFetches, "深挖全局配额 --deep-fetches")
	add(o.DeepPerHost, "深挖每主机份额 --deep-per-host")
	add(o.SitemapEntries, "站点入口数 --sitemap-entries")
	add(o.HostEntries, "每个已发现主机入口数 --host-entries")
	add(o.HostEntriesTotal, "已发现主机合计入口数 --host-entries-total")
	return strings.Join(parts, "; ")
}

// deepAdviceLines 是深挖配额撞顶时的建议行。
func deepAdviceLines(d *report.DeepAdvice) []string {
	if d == nil {
		return nil
	}
	var out []string
	if d.NeedGlobal > 0 {
		x := fmt.Sprintf("      想多取回: 全局配额现为 %d, 把 --deep-fetches 加大到 >= %d", d.Limit, d.NeedGlobal)
		if d.OverGlobal == 0 {
			// 全局配额没有挡过人, 但已经刚好用满: 只调每主机份额会去吃全局名额, 排在后面的主机反而取不到。
			x += " (和 --deep-per-host 一起调: 单调每主机份额会占用全局名额, 排在后面的主机会被挤掉)"
		}
		if d.MaxEffectiveGlobal > 0 && d.NeedGlobal > d.MaxEffectiveGlobal {
			x += fmt.Sprintf(" (当前请求预算下最多生效 %d, 即预算的十分之一; 要更多请同时加大 --max-requests)", d.MaxEffectiveGlobal)
		}
		out = append(out, x+"。")
	}
	if d.OverHost > 0 {
		out = append(out, fmt.Sprintf("      想多取回: 每主机份额现为 %d, 把 --deep-per-host 加大到 >= %d (最大 %d)。",
			d.HostShare, d.NeedHost, crawler.MaxDeepPerHostOpt))
	}
	if d.OverBytes > 0 {
		out = append(out, fmt.Sprintf("      另有 %d 个是被累计体积上限 (%d MB) 挡的: 这一道是内存与流量的底线, 没有选项可调。",
			d.OverBytes, d.BytesCapMB))
	}
	if d.OverGlobal > 0 || d.OverHost > 0 {
		out = append(out, "      每个名额是一次真实请求加一份内存里的脚本正文, 调得越大越慢、越占内存。")
	}
	return out
}

// sitemapAdviceLine 是目标站点 robots/sitemap 入口撞顶时的建议。
func sitemapAdviceLine(s *report.SitemapAdvice) string {
	if s == nil {
		return ""
	}
	x := fmt.Sprintf("      想多采纳: 把 --sitemap-entries 加大到 >= %d (现为 %d)", s.Need, s.Cap)
	if s.Need > s.MaxEffective {
		switch s.BoundBy {
		case "max_pages":
			x += fmt.Sprintf("; 当前设置下最多生效 %d (最多页数 --max-pages 的一半), 要更多请同时加大 --max-pages", s.MaxEffective)
		case "max_requests":
			x += fmt.Sprintf("; 当前设置下最多生效 %d (请求预算 --max-requests 的二十分之一), 要更多请同时加大 --max-requests", s.MaxEffective)
		default:
			x += fmt.Sprintf("; 最大 %d", s.MaxEffective)
		}
	}
	return x + "。"
}

// hostAdviceLines 是通配符发现的主机的入口撞顶时的建议行。
func hostAdviceLines(h *report.HostEntriesAdvice) []string {
	if h == nil {
		return nil
	}
	var out []string
	if h.PerHostDropped > 0 {
		if h.PerHostBoundByPages {
			out = append(out, fmt.Sprintf("      每主机入口数现在被「每主机页数」的一半压在 %d, 调 --host-entries 没用, 要先加大 --pages-per-host。", h.PerHost))
		} else {
			out = append(out, fmt.Sprintf("      想多采纳: 每主机现为 %d 个, 把 --host-entries 加大到 >= %d (最大 %d); 它们跟主机自己的页数配额分同一份。",
				h.PerHost, h.NeedPerHost, crawler.MaxHostEntriesOpt))
			if h.MaxEffectivePerHost > 0 && h.NeedPerHost > h.MaxEffectivePerHost {
				// 每主机入口数最多占每主机页数的一半: 想要的比这个大, 单调 --host-entries 不会全部生效。
				out = append(out, fmt.Sprintf("      但每主机入口数最多占「每主机页数」的一半, 当前设置下最多生效 %d, 要更多请同时加大 --pages-per-host。", h.MaxEffectivePerHost))
			}
		}
	}
	if h.NeedTotal > 0 {
		x := fmt.Sprintf("      想多采纳: 合计现为 %d 个, 把 --host-entries-total 加大到 >= %d", h.Total, h.NeedTotal)
		if h.MaxEffectiveTotal > 0 && h.NeedTotal > h.MaxEffectiveTotal {
			x += fmt.Sprintf(" (当前请求预算下最多生效 %d, 即预算的五十分之一; 要更多请同时加大 --max-requests)", h.MaxEffectiveTotal)
		}
		out = append(out, x+"。")
	}
	return out
}
