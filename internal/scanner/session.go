package scanner

import (
	"regexp"
	"strings"
)

// SessionState describes the actual state of the credentials in one scan carrying a login session.
type SessionState int

const (
	// SessionNone means no credentials were supplied, so it was an anonymous scan to begin with.
	SessionNone SessionState = iota
	// SessionActive means the credentials are valid and the login session holds.
	SessionActive
	// SessionIneffective means credentials were given, but the page fetched with them is no
	// different from the page fetched without them.
	//
	// The most common reason is that the credentials have already expired, or that half of them was
	// missed when copying.
	// The user believes they are scanning the area behind the login, while what is really being
	// scanned is still the public pages -- and the public pages were scanned by thousands of people
	// long ago.
	SessionIneffective
	// SessionLost means they were valid at the start and expired half way through the scan.
	//
	// The results from the second half are all void: what was scanned is the site logged out, so
	// reporting "no vulnerabilities found" means nothing.
	SessionLost
)

func (s SessionState) String() string {
	switch s {
	case SessionActive:
		return "valid"
	case SessionIneffective:
		return "did not take effect"
	case SessionLost:
		return "expired mid-scan"
	}
	return "not used"
}

// loggedInMarks are the page markers for "currently logged in".
//
// The logout link is the most reliable one of them: if it appears on the page, the session can be
// taken as logged in with near certainty.
var loggedInMarks = []string{
	"logout", "log-out", "signout", "sign-out", "登出", "退出登录", "注销",
	"mypage", "my-account", "myaccount", "我的账户", "个人中心",
}

// loggedOutMarks are the page markers for "currently logged out".
var loggedOutMarks = []string{
	"请登录", "立即登录", "sign in", "sign-in", "log in", "log-in",
	"登录", "註冊", "create account", "forgot password", "忘记密码",
}

var tagStrip = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>`)

// looksLoggedIn judges the login state from the page content.
//
// It returns (logged in, could it be judged). When it cannot be judged the second return value is
// false -- and at that point guessing is out of the question: if the guess goes the wrong way, in
// the direction of "it is still logged in", the whole scan round that follows runs for nothing on
// logged-out pages and ends by handing out a meaningless "no vulnerabilities found".
func looksLoggedIn(body string) (bool, bool) {
	low := strings.ToLower(tagStrip.ReplaceAllString(body, " "))
	in, out := 0, 0
	for _, m := range loggedInMarks {
		if strings.Contains(low, strings.ToLower(m)) {
			in++
		}
	}
	for _, m := range loggedOutMarks {
		if strings.Contains(low, strings.ToLower(m)) {
			out++
		}
	}
	if in == 0 && out == 0 {
		return false, false
	}
	if in == out {
		// A login page too often carries leftover script with the word "logout" in it, and
		// conversely a page behind the login may still keep the word "login". On a tie, no
		// conclusion is drawn.
		return false, false
	}
	return in > out, true
}

// ClassifySession compares the page fetched "with credentials" against the page fetched "without
// credentials", to judge whether the credentials are of any use at all.
//
// Looking only at the difference in length is not enough: timestamps, random ids and ad slots are
// everywhere on a page, so two fetches were never going to be identical. The test is therefore
// "do the login-state markers differ" -- only when the one with credentials looks logged in and the
// one without looks logged out have the credentials really taken effect.
func ClassifySession(withCred, without string) SessionState {
	if strings.TrimSpace(withCred) == "" {
		return SessionNone
	}
	inA, okA := looksLoggedIn(withCred)
	inB, okB := looksLoggedIn(without)

	// the one with credentials is clearly logged in and the one without clearly is not -- the credentials really do work
	if okA && okB && inA && !inB {
		return SessionActive
	}
	// the one with credentials is clearly logged out -- the credentials are broken
	if okA && !inA {
		return SessionIneffective
	}
	// both came out the same (both logged in or both logged out), so the credentials made no difference at all
	if okA && okB && inA == inB {
		return SessionIneffective
	}
	// When it cannot be judged, no conclusion is drawn and it is treated as "valid".
	//
	// That direction was chosen deliberately: reporting "the credentials are invalid" whenever it
	// cannot be judged would have a pile of perfectly normal scans running under a glaring warning,
	// and in time the user stops reading warnings at all -- which is worse than not warning.
	return SessionActive
}

// SessionWarning returns what the user should be told, or the empty string when there is no problem.
func SessionWarning(st SessionState) string {
	switch st {
	case SessionIneffective:
		return "Warning: login credentials were supplied, but the page fetched with them is no different from the page fetched without them.\n" +
			"  This is almost certainly because the credentials have already expired, or because half of them was missed when copying.\n" +
			"  Which means what was scanned this time is still the public pages -- and the public pages were scanned by thousands of people long ago,\n" +
			"  while not one part of the area behind the login was touched. Please take a fresh set of credentials and scan again."
	case SessionLost:
		return "Warning: the login session expired during the scan.\n" +
			"  The part after it expired scanned the site logged out, that stretch of results cannot be used --\n" +
			"  \"no vulnerabilities found\" means nothing in this situation.\n" +
			"  Usual causes: the session timed out, or the scan stepped on an endpoint that makes the server log you out.\n" +
			"  Please take a fresh set of credentials and rescan, and if need be exclude the suspect paths with --skip-param or with the scope."
	}
	return ""
}
