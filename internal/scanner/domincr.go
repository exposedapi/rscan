package scanner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/verify"
)

// 并行 DOM 的"可续测"检测。
//
// scanDOMTarget (dom.go) 一次做完一个页面的全部检测, 中途无法暂停、也记不住做到哪了。
// 并行 DOM 要在抓取还没结束时先测一部分, 抓完之后再补上缺的, 所以需要一份"这个页面已经测过什么"的账:
// domRecord。scanDOMIncremental 就是按账办事的版本 —— 同一套步骤、同一个顺序,
// 每一步做完才记账; 没做完 (出错、被拦、超时、被叫停) 的一步不记, 下一次接着做。
//
// 刻意不改 scanDOMTarget / ScanDOM / BuildDOMTargets 一个字节: 默认流程的行为靠 diff 证明没变,
// 而本文件在"账是空的、阶段是默认阶段"时的行为靠 TestIncrementalMatchesDefault 钉成和它一致。

// domRecord 是一个页面的检测账。同一时刻只有一个执行者持有 mu。
type domRecord struct {
	mu sync.Mutex

	dep       bool                     // 提前检测时它的名字依赖全站排名
	mined     []string                 // 创建时的脚本名字 (只读切片头)
	handlers  []crawler.MessageHandler // 创建时的消息处理器 (只读, 续测时重造消息形状用)
	r1Done    bool                     // 第一轮 (片段 + 非 URL 来源) 已完成
	framework string                   // 第一轮看到的前端模板框架
	ppDone    bool                     // 原型链污染探测已完成
	tmplDone  bool                     // 模板注入探测已完成 (没有框架时不需要)
	abandoned bool                     // 默认语义下第一轮被拦, 已放弃 (和 scanDOMTarget 一样不再做后面的)
	reserved  bool                     // 第一轮的片段里带了静态保留名单
	msgSig    string                   // 第一轮投递的消息形状签名
	frag      []string                 // 已被片段探针覆盖的名字 (只追加)
	query     []string                 // 已被查询串探针覆盖的名字 (只追加)
	done      map[string]bool

	// 提前阶段的第一轮跑在独立的浏览器上下文里, 拿到的 cookie 可能比默认流程 (抓取后、同一个配置目录) 少。
	// cookieKnown 为真时 cookieR1 是当时后台上下文里这个页面可见的 cookie 名; 收尾阶段发现默认上下文里现在
	// 多出了别的名字 (抓取过程中才冒出来的会话 / 同意 cookie), 这个页面的第一轮就用默认语义重做一遍,
	// 并拿结果和提前那一轮比: 一样就保留提前的账, 不一样说明页面行为依赖这些 cookie, 整页重测。
	cookieKnown bool
	cookieR1    []string
	r1Obs       []r1Obs // 第一轮的观察 (sink 命中归到哪个位置 + 框架), 用来和重做的那一轮比
	cmp         *r1Cmp  // 收尾阶段重做第一轮时挂着的对照
	staleDiff   bool    // 最近一次重做第一轮发现行为不同 (整页重测)

	blockedEarly int8  // 提前阶段被拦的次数 (不计入全局拦截统计)
	failedEarly  int8  // 提前阶段失败的次数
	loads        int32 // 为这个页面发起的浏览器访问数
	poisoned     bool  // 执行时 panic 过: 收尾阶段当作没有账, 整页重来
	deferred     bool  // 上一轮把查询串轮留给了后面

	// gmu 保护 view: 调度器 / 悔恨闸读账时不能去拿 mu (执行者一步可能占着它好几秒),
	// 所以执行者每次做完一步把要给别人看的几个字段抄一份放这里。加锁顺序: mu -> gmu, d.mu -> gmu。
	gmu  sync.Mutex
	view recView
}

// recView 是账里给调度器看的那一份。
type recView struct {
	r1Done, reserved, abandoned, poisoned, deferred bool
	blockedEarly                                    int8
	frag                                            []string
}

// publishLocked 把当前状态抄给调度器。调用方须持有 r.mu。
func (r *domRecord) publishLocked() {
	r.gmu.Lock()
	r.view = recView{
		r1Done: r.r1Done, reserved: r.reserved, abandoned: r.abandoned,
		poisoned: r.poisoned, deferred: r.deferred, blockedEarly: r.blockedEarly,
		frag: r.frag[:len(r.frag):len(r.frag)],
	}
	r.gmu.Unlock()
}

func (r *domRecord) snapshot() recView {
	r.gmu.Lock()
	defer r.gmu.Unlock()
	return r.view
}

func containsName(list []string, n string) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// fragCovered 判断名字是否已被片段探针精确覆盖: 它在某次片段探针的"精确名字"位置上出现过。
//
// 带静态保留名单的第一轮 (rec.reserved) 里, 保留名只是追加在片段尾部: 只读片段前缀的页面根本看不到它,
// 所以保留名单只能多报发现, 不能当作"这个名字测过了" —— 最终名单里的名字只在保留名单里出现过的,
// 收尾阶段仍要补一次精确位置的片段探针 (见 domNeeds)。
func fragCovered(frag []string, n string) bool {
	return containsName(frag, n)
}

// fragSeen 是宽松的"见过": 精确名字, 或带了保留名单时落在保留名单里。只用来在比较提前 / 重做两轮观察时
// 判断某个位置两边是不是都探测过, 不用来判定覆盖。
func fragSeen(frag []string, reserved bool, n string) bool {
	if containsName(frag, n) {
		return true
	}
	if reserved {
		_, ok := domReserveSet()[n]
		return ok
	}
	return false
}

// shapesSig 是一组消息形状的签名 (fmt 打印 map 时键是排好序的, 所以稳定)。
func shapesSig(shapes []map[string]string) string {
	if len(shapes) == 0 {
		return ""
	}
	return fmt.Sprint(shapes)
}

// domLoadKind 区分浏览器访问是哪一类, 只用于统计。
type domLoadKind int

const (
	loadR1 domLoadKind = iota
	loadFrag
	loadMsg
	loadQuery
)

// domPhase 描述这一次执行的性质。零值就是默认阶段 (收尾阶段用): 默认语义、不预留名单、不让步。
type domPhase struct {
	// early 为真是提前阶段: 被拦 / 失败的一步不记账、不碰全局拦截统计和主机放弃计数,
	// 留给收尾阶段按默认语义重做。
	early bool
	// reserve 非空时, 第一轮的片段尾部额外带上这份名单 (只在片段里, 不多一次访问; 只多报发现, 不算覆盖)。
	reserve []string
	// deferQuery 为真时不做查询串轮 (留到抓取结束之后按最终名字一次做完)。
	deferQuery bool
	// stop 关闭表示叫停: 每一步之间检查, 在途的一步照常做完。
	stop <-chan struct{}
	// abort 返回真表示整个提前阶段已经停用 (被拦 / 失败次数到了阈值), 和 stop 一样处理。
	abort func() bool

	onEarlyBlocked func()
	onEarlyFailed  func(err error)
	onEarlyOK      func()
	onLoad         func(kind domLoadKind)
}

func (ph *domPhase) load(k domLoadKind) {
	if ph.onLoad != nil {
		ph.onLoad(k)
	}
}

// interrupted 报告提前阶段是否被叫停 (只对提前阶段生效)。
func (ph *domPhase) interrupted() bool {
	if !ph.early {
		return false
	}
	select {
	case <-ph.stop:
		return true
	default:
	}
	return ph.abort != nil && ph.abort()
}

type stepResult int

const (
	stepOK          stepResult = iota // 访问成功, 可以处理结果
	stepBlocked                       // 访问成功但页面是防护设备的拦截页
	stepFailedEarly                   // 提前阶段的失败: 出错, 或没读到页面状态 (超时), 这一步不算做完
	stepErr                           // 默认语义下的出错: 和 scanDOMTarget 一样算访问过, 但没有结果可处理
)

// judgeVisit 按阶段判定一次访问的结果, 同时记失败 / 被拦的账。
//
// 提前阶段的完成条件: err == nil 且读到了页面状态 (res.URL 非空) 且不是拦截页。
// 超时在 Browser.visit 里不返回错误, 而是返回一个什么都没读到的结果 (URL 为空) ——
// 默认流程把它当作"测过了", 提前阶段不行: 否则机器一忙, 提前阶段会把大批页面
// 记成"已测完", 收尾阶段再也不会补。
func (s *Scanner) judgeVisit(ph *domPhase, rec *domRecord, res verify.VisitResult, err error) stepResult {
	if !ph.early {
		if err != nil {
			return stepErr
		}
		if res.Blocked {
			return stepBlocked
		}
		return stepOK
	}
	if err != nil || res.URL == "" {
		rec.failedEarly++
		if ph.onEarlyFailed != nil {
			ph.onEarlyFailed(err)
		}
		return stepFailedEarly
	}
	if res.Blocked {
		rec.blockedEarly++
		if ph.onEarlyBlocked != nil {
			ph.onEarlyBlocked()
		}
		return stepBlocked
	}
	if ph.onEarlyOK != nil {
		ph.onEarlyOK()
	}
	return stepOK
}

// scanDOMIncremental 按账检测一个页面, 返回"被要求做的都做完了"。调用方须持有 rec.mu。
//
// 步骤和顺序与 scanDOMTarget 一致 (S1 第一轮, S2 片段补缺, S3 消息形状, S4 污染 / 模板, S5 查询串),
// 区别只有: 每一步先看账, 做过的不重做; 做完一步才记账 (访问返回、结果处理完、ctx 没取消);
// 提前阶段的被拦 / 失败不记账也不碰全局统计。
// abandonBlockedPage 收拾"默认语义下这一页的访问被拦"的残局, 与默认路径 (dom.go:160-166) 逐条一致:
// 记一次拦截, 并且 —— 若这次拦截让该主机刚好跨过停用阈值 —— 如实记下这一页确实丢了查询串那一轮。
//
// 漏掉后半句的后果是静默的: 访问序列、发现数、拦截计数三样都看不出差别, 只有覆盖留档里
// "被省掉了查询串轮"的主机名单会凭空少一个, 于是报告把一个真实的覆盖缺口说成"干净"。
// queryRoundSkipped 自身只在主机确实已停用时才记账 (queryprobe.go 的 skip), 所以这里无条件调用
// 不会多记; 外层那道判断只是"这一页本来有没有查询串轮可丢"。
func (s *Scanner) abandonBlockedPage(t DOMTarget, rec *domRecord, slots []slot, pageHost string) {
	s.noteBlocked(t.URL)
	if len(QueryProbeURL(t.URL, QuerySlots(slots))) > 0 {
		s.queryRoundSkipped(pageHost)
	}
	rec.abandoned = true
}

func (s *Scanner) scanDOMIncremental(ctx context.Context, t DOMTarget, rec *domRecord, ph domPhase) (complete bool) {
	if ctx.Err() != nil {
		return false
	}
	if rec.abandoned {
		return true
	}
	prefix := "xq" + detect.RandToken(8)
	slots := buildSlots(t, prefix, maxDOMParamsPerPage)
	if len(slots) == 0 {
		return true
	}
	// 查询串探测的开关按主机记 (见 queryprobe.go): 判定和记账都要带这个页面的主机名。
	// 提到函数开头是因为 S1/S2/S3 的被拦收尾和 S5 的查询串轮都要用它, 和 dom.go:135 的位置对应。
	pageHost := hostOf(t.URL)
	if rec.done == nil {
		rec.done = map[string]bool{}
	}
	defer rec.publishLocked()

	var fragNames, queryNames []string
	for _, sl := range slots {
		switch sl.kind {
		case slotFragmentQuery:
			fragNames = append(fragNames, sl.param)
		case slotQuery:
			if safeParamName(sl.param) {
				queryNames = append(queryNames, sl.param)
			}
		}
	}

	// ---- S1: 第一轮 ----
	//
	// 片段探测 + 非 URL 来源 + 原型链污染 + 模板注入, 和 scanDOMTarget 的第一轮一样。
	if !rec.r1Done {
		fragSlots := FragmentSlots(slots)
		nonURL := NonURLSlots(slots)
		all := slots
		var extra []slot
		if len(ph.reserve) > 0 {
			extra = reserveSlots(slots, prefix, ph.reserve)
			all = append(append([]slot(nil), slots...), extra...)
		}
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadR1)
		src := SourceTaintsFor(nonURL)
		for _, sl := range nonURL {
			if sl.kind == slotPostMessage {
				src.MessageShapes = fillMessageShapes(t.MsgShapes, sl.probeValue())
				break
			}
		}
		// 提前阶段: 请后台上下文报告这次访问时它手里有哪些 cookie 名 (见 verify/bgcookies.go)。
		vctx := ctx
		var cobs *verify.BGObserver
		if ph.early {
			cobs = verify.NewBGObserver()
			vctx = verify.WithBGObserver(ctx, cobs)
		}
		res, err := s.ver.VisitWithSources(vctx, reservedFragmentURL(t.URL, fragSlots, extra), prefix, src)
		if ctx.Err() != nil {
			return false
		}
		rec.cookieKnown, rec.cookieR1 = false, nil
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			return false
		case stepBlocked:
			if ph.early {
				return false
			}
			s.abandonBlockedPage(t, rec, slots, pageHost)
			rec.cmp = nil
			return true
		case stepOK:
			s.noteLibs(t.URL, res.Libs)
			s.processSinks(ctx, t.URL, all, res, rec.done)
			if ctx.Err() != nil {
				return false
			}
			rec.framework = res.Framework
			obsNow := r1Observations(all, res)
			if rec.cmp != nil && r1Differs(rec.cmp, obsNow, fragNames) {
				// 页面在默认上下文里 (带着抓取积攒的状态) 的行为和提前那一轮不同: 提前那份账不可信,
				// 污染 / 模板 / 查询串全部按默认语义重做。
				rec.ppDone, rec.tmplDone = false, false
				rec.query, rec.deferred = nil, false
				rec.staleDiff = true
			}
			rec.r1Obs = obsNow
			if cobs != nil {
				rec.cookieR1, rec.cookieKnown = cobs.Cookies()
			}
		case stepErr:
			// 默认流程: 出错的第一轮不做污染 / 模板探测, 直接进查询串轮。
			rec.ppDone, rec.tmplDone = true, true
		}
		rec.cmp = nil
		rec.r1Done = true
		rec.reserved = len(extra) > 0
		rec.msgSig = shapesSig(t.MsgShapes)
		rec.frag = append(rec.frag, fragNames...)
		rec.publishLocked()
	}

	// ---- S2: 片段补缺 ----
	//
	// 最终要测的名字里第一轮没覆盖到的 (排名后来变了、目标后来多了自带名字),
	// 一次访问补上。整段片段那个位置必须带上: 读整个片段的脚本拿到的是整串。
	var missingFrag []string
	for _, n := range fragNames {
		if !fragCovered(rec.frag, n) {
			missingFrag = append(missingFrag, n)
		}
	}
	if len(missingFrag) > 0 {
		if ph.interrupted() {
			return false
		}
		var sel []slot
		for _, sl := range slots {
			if sl.kind == slotFragmentWhole || (sl.kind == slotFragmentQuery && containsName(missingFrag, sl.param)) {
				sel = append(sel, sl)
			}
		}
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadFrag)
		res, err := s.ver.Visit(ctx, FragmentProbeURL(t.URL, sel), prefix)
		if ctx.Err() != nil {
			return false
		}
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			return false
		case stepBlocked:
			if ph.early {
				return false
			}
			s.abandonBlockedPage(t, rec, slots, pageHost)
			return true
		case stepOK:
			s.processSinks(ctx, t.URL, slots, res, rec.done)
			if ctx.Err() != nil {
				return false
			}
		}
		rec.frag = append(rec.frag, missingFrag...)
		rec.publishLocked()
	}

	// ---- S3: 消息形状 ----
	//
	// 页面的 message 处理器是抓取过程中陆续登记的; 第一轮之后才多出来 / 变了的形状,
	// 单独投递一次 (只投消息, 不重复别的来源)。
	if n := len(t.MsgShapes); n > 0 && rec.msgSig != shapesSig(t.MsgShapes) {
		if ph.interrupted() {
			return false
		}
		var pm slot
		for _, sl := range slots {
			if sl.kind == slotPostMessage {
				pm = sl
				break
			}
		}
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadMsg)
		src := verify.SourceTaints{Message: pm.probeValue(), MessageShapes: fillMessageShapes(t.MsgShapes, pm.probeValue())}
		res, err := s.ver.VisitWithSources(ctx, stripFragment(t.URL), prefix, src)
		if ctx.Err() != nil {
			return false
		}
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			return false
		case stepBlocked:
			if ph.early {
				return false
			}
			s.abandonBlockedPage(t, rec, slots, pageHost)
			return true
		case stepOK:
			s.processSinks(ctx, t.URL, slots, res, rec.done)
			if ctx.Err() != nil {
				return false
			}
		}
		rec.msgSig = shapesSig(t.MsgShapes)
		rec.publishLocked()
	}

	// ---- S4: 原型链污染 / 模板注入 ----
	//
	// 提前阶段用"报告成败"的变体 (domincr_probes.go): 出错 / 超时 / 被拦的访问不能记成做完,
	// 否则机器一忙收尾阶段就再也不会补。默认阶段原样调用默认流程的函数。
	if !rec.ppDone {
		if ph.interrupted() {
			return false
		}
		if ph.early {
			if !s.probePPEarly(ctx, &ph, rec, t.URL) {
				return false
			}
		} else {
			s.probePrototypePollution(ctx, t.URL)
		}
		if ctx.Err() != nil {
			return false
		}
		rec.ppDone = true
		rec.publishLocked()
	}
	if rec.framework != "" && !rec.tmplDone {
		if ph.interrupted() {
			return false
		}
		if ph.early {
			if !s.probeTemplateEarly(ctx, &ph, rec, t.URL, slots, rec.framework) {
				return false
			}
		} else {
			s.probeTemplateInjection(ctx, t.URL, slots, rec.framework)
		}
		if ctx.Err() != nil {
			return false
		}
		rec.tmplDone = true
		rec.publishLocked()
	}

	// ---- S5: 查询串轮 ----
	//
	// 这一轮会真的发给服务端, 小批发送。默认阶段里被拦照默认流程处理 (记一次、可能触发止损);
	// 提前阶段里被拦只记在这个页面的账上, 留给收尾阶段重做。
	var missingQuery []string
	for _, n := range queryNames {
		if !containsName(rec.query, n) {
			missingQuery = append(missingQuery, n)
		}
	}
	if len(missingQuery) == 0 {
		rec.deferred = false
		return true
	}
	if ph.deferQuery {
		rec.deferred = true
		return true
	}
	rec.deferred = false
	// 因停用而没做的那一轮必须记进"被省掉了查询串轮"的名单 (与 dom.go:198-201 同一个写法),
	// 否则并行模式下这个覆盖缺口在报告里看不见, 等于默默少测。pageHost 在函数开头取。
	if s.queryProbeDisabled(pageHost) {
		s.queryRoundSkipped(pageHost)
		return true
	}
	var usable []slot
	for _, sl := range slots {
		if sl.kind == slotQuery && safeParamName(sl.param) && containsName(missingQuery, sl.param) {
			usable = append(usable, sl)
		}
	}
	complete = true
	for i := 0; i < len(usable); i += maxQueryProbeParams {
		if ctx.Err() != nil {
			return false
		}
		if s.queryProbeDisabled(pageHost) {
			s.queryRoundSkipped(pageHost)
			return true
		}
		if ph.interrupted() {
			return false
		}
		j := min(i+maxQueryProbeParams, len(usable))
		batch := usable[i:j]
		markCovered := func() {
			for _, sl := range batch {
				rec.query = append(rec.query, sl.param)
			}
			rec.publishLocked()
		}
		urls := QueryProbeURL(t.URL, batch)
		if len(urls) == 0 {
			markCovered()
			continue
		}
		u := urls[0]
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadQuery)
		res, err := s.ver.Visit(ctx, u, prefix)
		if ctx.Err() != nil {
			return false
		}
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			complete = false
			continue
		case stepBlocked:
			if ph.early {
				complete = false
				continue
			}
			s.noteBlocked(u)
			markCovered()
			continue
		case stepErr:
			markCovered()
			continue
		}
		s.processSinks(ctx, t.URL, slots, res, rec.done)
		if ctx.Err() != nil {
			return false
		}
		markCovered()
	}
	return complete
}

// domNeeds 判断收尾阶段还要不要为这个页面做事。调用方须持有 rec.mu。
//
// 只有"账上证明了一切都做完"才返回 false: 第一轮、污染、模板 (有框架时) 都完成,
// 最终名字全被片段探针覆盖, 消息形状没有新增, 查询串轮 (没被停用时) 最终名字也全测过。
// 默认语义下已经放弃的 (第一轮被拦) 也不用再做, 和 scanDOMTarget 一样。
func (s *Scanner) domNeeds(t DOMTarget, rec *domRecord) bool {
	if rec.abandoned {
		return false
	}
	if !rec.r1Done || !rec.ppDone || (rec.framework != "" && !rec.tmplDone) {
		return true
	}
	names := dedupeNames(t.URL, t.Params, maxDOMParamsPerPage)
	for _, n := range names {
		if !fragCovered(rec.frag, n) {
			return true
		}
	}
	if len(t.MsgShapes) > 0 && rec.msgSig != shapesSig(t.MsgShapes) {
		return true
	}
	// 这里只是"还要不要做事"的判断, 不是真的省掉了一轮, 所以只查不记 ——
	// domNeeds 也被 ClassifyFinal 当纯分类谓词调用, 在这里记账会让日志统计凭空改变账目。
	// 真正的记账在 scanDOMIncremental (做到一半被停用) 和收尾闸门 (见 domQueryRoundLost)。
	if !s.queryProbeDisabled(hostOf(t.URL)) {
		for _, n := range names {
			if safeParamName(n) && !containsName(rec.query, n) {
				return true
			}
		}
	}
	return false
}

// domQueryRoundLost 判断这一页是不是"只因为该主机的查询串探测被停用, 才留着查询串那一轮没做"。
// 调用方须持有 rec.mu。
//
// 它存在的唯一理由是补上一个静默的覆盖缺口: 收尾闸门看到 domNeeds 为假就跳过这一页,
// 而 domNeeds 为假有两种成因 —— 真的全做完了, 和"剩下的只有查询串名字、但该主机已停用"。
// 后一种是实打实少测了一轮, 不记的话报告里这台主机不会出现在"被省掉了查询串轮"的名单上,
// 于是一个真实的覆盖缺口被说成干净。rec.abandoned 那条路不在这里记 (abandonBlockedPage 已经记过)。
func (s *Scanner) domQueryRoundLost(t DOMTarget, rec *domRecord) bool {
	if rec.abandoned || !s.queryProbeDisabled(hostOf(t.URL)) {
		return false
	}
	for _, n := range dedupeNames(t.URL, t.Params, maxDOMParamsPerPage) {
		if safeParamName(n) && !containsName(rec.query, n) {
			return true
		}
	}
	return false
}

// ---- 片段保留名单 ----

var reserveCache struct {
	once sync.Once
	list []string
	set  map[string]struct{}
}

func initReserve() {
	reserveCache.once.Do(func() {
		set := map[string]struct{}{}
		var list []string
		add := func(n string) {
			if _, ok := set[n]; !ok {
				set[n] = struct{}{}
				list = append(list, n)
			}
		}
		for _, n := range crawler.KnownParamNames() {
			add(n)
		}
		for _, n := range commonFragmentParams {
			add(n)
		}
		sort.Strings(list)
		reserveCache.list, reserveCache.set = list, set
	})
}

// domReserveNames 是片段保留名单: 爬虫认得的高价值名字 + 静态兜底名单, 去重排序, 约 85 个。
// 排名还没稳定的页面 (名字依赖全站排名) 提前检测时把它们一并追加在片段探针的尾部: 片段不发给服务端,
// 也不多一次浏览器访问, 能多报一些发现。但它们只是"附赠"的探测, 不算覆盖 —— 只读片段前缀的页面看不到尾部,
// 最终名字里的名字仍要在精确位置探测一次 (见 fragCovered / domNeeds)。
func domReserveNames() []string {
	initReserve()
	return reserveCache.list
}

func domReserveSet() map[string]struct{} {
	initReserve()
	return reserveCache.set
}

// reserveSlots 在 slots 的基础上追加保留名单里尚未出现的名字, 只有片段位置。
// 污点后缀接着现有位置往下编; 后缀只有两位字母, 用到 26*26 为止。
func reserveSlots(slots []slot, prefix string, reserve []string) []slot {
	have := make(map[string]struct{}, len(slots))
	for _, sl := range slots {
		if sl.param != "" {
			have[sl.param] = struct{}{}
		}
	}
	var out []slot
	idx := len(slots)
	for _, n := range reserve {
		if _, ok := have[n]; ok {
			continue
		}
		if idx >= 26*26 {
			break
		}
		out = append(out, slot{kind: slotFragmentQuery, param: n, taint: prefix + taintSuffix(idx)})
		idx++
	}
	return out
}

// reservedFragmentURL 构造第一轮的片段探针 URL。
//
// 精确名字和整段片段的部分与 FragmentProbeURL 逐字节相同 (直接调用它), 保留名单的键值对
// 只追加在最后。这样哪怕页面对过长的片段处理不一致 (截断、拒绝、跳转), 前面那部分
// 也和默认流程发出去的一样。没有保留名单时返回的就是 FragmentProbeURL 的结果。
func reservedFragmentURL(base string, exact, extra []slot) string {
	u := FragmentProbeURL(base, exact)
	if len(extra) == 0 {
		return u
	}
	pairs := make([]string, 0, len(extra))
	for _, sl := range extra {
		pairs = append(pairs, sl.param+"="+sl.probeValue())
	}
	if strings.Contains(u, "#?") {
		return u + "&" + strings.Join(pairs, "&")
	}
	return u + "#?" + strings.Join(pairs, "&")
}

// ---- 第一轮观察 / 对照 ----

// r1Obs 是第一轮里的一条观察: 某个位置的污点流进了某个 sink (label = 位置的报告写法), 或页面用了某个框架 (label = "fw")。
type r1Obs struct{ label, sink string }

// r1Cmp 是收尾阶段重做第一轮时挂着的对照: 提前那一轮的观察和它当时探测过的片段名字。
type r1Cmp struct {
	obs      []r1Obs
	frag     []string
	reserved bool
}

// r1Observations 把第一轮的结果整理成有序去重的观察列表 (与随机前缀无关)。
func r1Observations(slots []slot, res verify.VisitResult) []r1Obs {
	seen := map[r1Obs]struct{}{}
	for _, h := range res.Hits {
		sink := h.SinkName()
		if sink == "" {
			continue
		}
		sl, ok := attribute(slots, h.Value)
		if !ok {
			continue
		}
		seen[r1Obs{sl.Label(), sink}] = struct{}{}
	}
	if res.Framework != "" {
		seen[r1Obs{"fw", res.Framework}] = struct{}{}
	}
	out := make([]r1Obs, 0, len(seen))
	for o := range seen {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].label != out[j].label {
			return out[i].label < out[j].label
		}
		return out[i].sink < out[j].sink
	})
	return out
}

const fragLabelPrefix = "location.hash:?"

// r1Differs 判断重做的第一轮 (warm, 当前最终名字) 和提前那一轮 (cold) 的观察是否不同。
// 只比较两边都探测过的位置: 片段里的某个名字只有在提前那轮见过 (含保留名单) 且这一轮的精确名字里也有,
// 才参与比较; 其余位置 (整段片段、各非 URL 来源) 总是参与。框架算一条观察。
func r1Differs(c *r1Cmp, warm []r1Obs, warmFrag []string) bool {
	comparable := func(o r1Obs) bool {
		if !strings.HasPrefix(o.label, fragLabelPrefix) {
			return true
		}
		n := strings.TrimPrefix(o.label, fragLabelPrefix)
		return fragSeen(c.frag, c.reserved, n) && containsName(warmFrag, n)
	}
	set := func(list []r1Obs) map[r1Obs]struct{} {
		m := map[r1Obs]struct{}{}
		for _, o := range list {
			if comparable(o) {
				m[o] = struct{}{}
			}
		}
		return m
	}
	a, b := set(c.obs), set(warm)
	if len(a) != len(b) {
		return true
	}
	for o := range a {
		if _, ok := b[o]; !ok {
			return true
		}
	}
	return false
}

// reopenR1 让收尾阶段对一个提前测过第一轮的页面重做第一轮 (默认语义、最终名字、不带保留名单), 并挂上对照。
// 调用方须持有 rec.mu。
func (rec *domRecord) reopenR1() {
	rec.cmp = &r1Cmp{obs: rec.r1Obs, frag: rec.frag, reserved: rec.reserved}
	rec.r1Done = false
	rec.frag, rec.reserved, rec.msgSig = nil, false, ""
	rec.cookieKnown, rec.cookieR1 = false, nil
	rec.staleDiff = false
}
