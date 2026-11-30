package scanner

import (
	"context"

	"github.com/r1s1226/rscan/internal/model"
)

// 提前阶段的原型链污染 / 模板注入探测。
//
// 默认流程里的 probePrototypePollution (protopollute.go) 和 probeTemplateInjection (dom.go) 对出错、
// 超时 (读不到页面状态) 的访问一律 continue, 调用方无从得知"这一步其实没做成"。提前阶段不能这样:
// 机器一忙、浏览器优先级被降低时，这些访问更容易失败，而账一旦记成"做完", 收尾阶段就不会再补。
//
// 这里是两个"报告成败"的变体: 步骤、URL、发现的内容与默认的完全一致 (domincr_test.go 里的
// TestEarlyProbesReportSameFindingsAsDefault 钉住), 区别只有: 每次访问都过 judgeVisit,
// 出错 / 读不到页面状态 / 被拦的访问返回 false (这一步不算做完, 计入提前阶段的失败 / 被拦统计),
// 只有每个向量都得到了真实的、非错误、非超时、非拦截页的结果才返回 true。
// 默认阶段不走这里, 照旧调用默认流程的函数。

// probePPEarly 是 probePrototypePollution 的提前阶段变体。返回 true 表示这一步确实做完了。
func (s *Scanner) probePPEarly(ctx context.Context, ph *domPhase, rec *domRecord, pageURL string) bool {
	if s.ver == nil {
		return true
	}
	clean := stripFragment(pageURL)
	for _, v := range ppVectors() {
		if ctx.Err() != nil {
			return false
		}
		target := clean + "#" + v
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if s.judgeVisit(ph, rec, res, err) != stepOK {
			return false
		}
		if !res.Polluted {
			continue
		}
		if !s.takePollutedHost(target) {
			return true
		}
		evidence := "Object.prototype." + ppMarker + " 已被写入"
		if res.PollutedBy != "" {
			evidence += "; 污染源: " + res.PollutedBy
		}
		s.record(&model.Finding{
			Kind:       model.KindDOM,
			Severity:   model.SevMedium,
			Confidence: model.ConfConfirmed,
			URL:        target,
			Method:     "GET",
			Location:   model.LocFragment,
			Param:      "__proto__",
			Context:    model.CtxUnknown,
			Evidence:   evidence,
			DOMSource:  "location.hash",
			DOMSink:    "Object.prototype",
			TriggerURL: pageURL,
			CURL:       "在浏览器中打开: " + target,
			Remediation: "解析用户数据时拒绝 __proto__、constructor、prototype 这三个键名, " +
				"或改用 Object.create(null) / Map 承载解析结果。" +
				"注意: 单独看这条还不是 XSS —— 它是个原语, 要配上一个会读可选参数的 " +
				"gadget (库的 option 合并、模板默认值、脚本 src 拼接) 才能变成代码执行。" +
				"提交报告时请把那一环也找出来。" +
				" 这条走的是 URL 片段, 不会发给服务端, 所以 WAF 和服务端日志都拦不住也记不下。",
		})
		return true // 一个页面报一条就够
	}
	return true
}

// probeTemplateEarly 是 probeTemplateInjection 的提前阶段变体。返回 true 表示这一步确实做完了。
func (s *Scanner) probeTemplateEarly(ctx context.Context, ph *domPhase, rec *domRecord, pageURL string, slots []slot, framework string) bool {
	var fragSlot *slot
	for i := range slots {
		if slots[i].kind == slotFragmentWhole {
			fragSlot = &slots[i]
			break
		}
	}
	if fragSlot == nil {
		return true
	}
	for _, pv := range templatePayloads() {
		if ctx.Err() != nil {
			return false
		}
		target := PayloadURL(pageURL, *fragSlot, pv)
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if s.judgeVisit(ph, rec, res, err) != stepOK {
			return false
		}
		if !res.TemplateEval {
			continue
		}
		f := &model.Finding{
			Kind:       model.KindDOM,
			Severity:   model.SevHigh,
			Confidence: model.ConfConfirmed,
			URL:        target,
			Method:     "GET",
			Location:   model.LocFragment,
			Param:      "模板表达式",
			Payload:    pv,
			Context:    model.CtxUnknown,
			Evidence:   "页面渲染出了表达式的计算结果, 说明模板引擎执行了注入的表达式",
			TriggerURL: pageURL,
			DOMSink:    framework + " 模板求值",
			DOMSource:  "location.hash",
			CURL:       "在浏览器中打开: " + target,
			Remediation: "不要把用户数据拼进模板字符串。" +
				"AngularJS 用 ng-bind 或 {{::value}} 绑定数据而不是拼接模板, " +
				"Vue 用 v-text 代替 v-html 和动态模板编译。" +
				"模板注入不需要尖括号和引号, 只要一对花括号, 普通的字符转义拦不住它。",
		}
		s.record(f)
		return true
	}
	return true
}
