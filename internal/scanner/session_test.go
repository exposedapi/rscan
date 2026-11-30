package scanner

import (
	"strings"
	"testing"
)

const loggedInPage = `<html><body><a href="/logout">登出</a>
<a href="/mypage">个人中心</a><div>welcome back</div></body></html>`

const loggedOutPage = `<html><body><a href="/login">登录</a>
<form action="/signin"><input name=u></form><a href="/forgot">忘记密码</a></body></html>`

// An expired credential is the most common failure in a scan carrying a login session, and also the
// easiest one to overlook.
//
// The user believes they are scanning the area behind the login, while what is really being scanned
// is still the public pages -- and the public pages were scanned by thousands of people long ago.
// Unless this is called out, one "no vulnerabilities found" gets taken to mean "this site is clean",
// and that is false.
func TestExpiredCredentialIsCaught(t *testing.T) {
	// what comes back with the credentials is still the login page = the credentials are broken
	if got := ClassifySession(loggedOutPage, loggedOutPage); got != SessionIneffective {
		t.Errorf("expired credentials should be classed as did not take effect, got %s", got)
	}
	if SessionWarning(SessionIneffective) == "" {
		t.Error("credentials that did not take effect must produce a warning")
	}
}

// Valid credentials must not raise a warning -- a false warning is worse than none.
//
// With a normal scan running under a glaring warning, in time the user stops reading warnings, and
// the one time there really is a problem it gets skipped over as well.
func TestValidCredentialIsQuiet(t *testing.T) {
	if got := ClassifySession(loggedInPage, loggedOutPage); got != SessionActive {
		t.Errorf("valid credentials should be classed as valid, got %s", got)
	}
	if SessionWarning(SessionActive) != "" {
		t.Error("valid credentials must not produce a warning")
	}
}

// No credentials given is simply an anonymous scan and must not be treated as a fault.
func TestNoCredentialIsNotAProblem(t *testing.T) {
	if got := ClassifySession("", loggedOutPage); got != SessionNone {
		t.Errorf("with no credentials given it should be classed as not used, got %s", got)
	}
	if SessionWarning(SessionNone) != "" {
		t.Error("an anonymous scan must not produce a warning")
	}
}

// When the login state shows with and without the credentials alike, the credentials made no difference at all.
//
// That is mostly because the site never needed a login in the first place, or because the
// credentials actually come from a different session.
func TestNoDifferenceMeansIneffective(t *testing.T) {
	if got := ClassifySession(loggedInPage, loggedInPage); got != SessionIneffective {
		t.Errorf("both sides logged in means the credentials did nothing, got %s", got)
	}
}

// There must be no stray warning when it cannot be judged.
//
// Pages with neither a logged-in nor a logged-out marker are very common (API responses, blank
// pages, image-only pages). Forcing a verdict there would have normal scans running under a false
// warning.
func TestUndecidablePagesDoNotWarn(t *testing.T) {
	blank := `<html><body><div>hello world</div></body></html>`
	if got := ClassifySession(blank, blank); got != SessionActive {
		t.Errorf("when it cannot be judged it should be treated as valid, got %s", got)
	}
	if SessionWarning(ClassifySession(blank, blank)) != "" {
		t.Error("there must be no warning when it cannot be judged")
	}
}

// Words inside script and style must not affect the judgement.
//
// A page's JS is all but certain to contain the words "login"/"logout" (event names, route tables,
// analytics fields), and without stripping them out every page would be classed as logged in.
func TestScriptContentIsIgnored(t *testing.T) {
	page := `<html><body><a href="/login">登录</a>
<script>var routes={logout:"/logout",mypage:"/mypage"};</script>
<style>.logout{display:none}</style></body></html>`
	in, ok := looksLoggedIn(page)
	if !ok {
		t.Fatal("this page has a clear login marker, it should be possible to judge")
	}
	if in {
		t.Error("the body carries only \"login\", and the logout inside the script must not get it classed as logged in")
	}
}

// The warning about expiry must spell out that "that stretch of results cannot be used".
//
// Saying only "the session expired" is useless -- the user takes it to mean a few pages were simply
// missed, while in fact the "no vulnerabilities found" after the expiry is utterly meaningless.
func TestLostSessionWarningExplainsTheConsequence(t *testing.T) {
	w := SessionWarning(SessionLost)
	if w == "" {
		t.Fatal("a session that expires mid-scan must produce a warning")
	}
	if !strings.Contains(w, "cannot be used") && !strings.Contains(w, "means nothing") {
		t.Errorf("the warning must spell out that that stretch of results is void, got: %s", w)
	}
}
