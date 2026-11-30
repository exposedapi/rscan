// Package testapp provides a built-in practice target, used to verify the scanner end-to-end.
//
// It holds two kinds of endpoint at once: the ones that really are vulnerable, and the ones
// whose protection is done correctly. The former verify the detection ability, the latter verify
// that nothing is falsely reported. Neither of them can be left out,
// a scanner that only ever reports vulnerabilities and never shuts up is unusable in an enterprise.
package testapp

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
)

// Vuln describes one known vulnerability in the practice target; the tests assert the scan results against it.
type Vuln struct {
	Path    string
	Param   string
	Method  string
	Kind    string // reflected / stored / dom
	Comment string
}

// Expected returns every known vulnerability in the practice target.
func Expected() []Vuln {
	return []Vuln{
		{Path: "/reflect/text", Param: "q", Method: "GET", Kind: "reflected", Comment: "reflected verbatim in an HTML text node"},
		{Path: "/reflect/attr", Param: "q", Method: "GET", Kind: "reflected", Comment: "reflected verbatim inside a double-quoted attribute"},
		{Path: "/reflect/noangle", Param: "q", Method: "GET", Kind: "reflected", Comment: "only angle brackets are removed, quotes can still escape"},
		{Path: "/reflect/js", Param: "q", Method: "GET", Kind: "reflected", Comment: "quotes are escaped but the script closing tag is not filtered"},
		{Path: "/reflect/textarea", Param: "q", Method: "GET", Kind: "reflected", Comment: "textarea RCDATA does not filter the closing tag"},
		{Path: "/reflect/comment", Param: "q", Method: "GET", Kind: "reflected", Comment: "--> not filtered inside an HTML comment"},
		{Path: "/comment", Param: "text", Method: "POST", Kind: "reflected", Comment: "POST form reflection"},
	}
}

// SafePaths returns the endpoints whose protection is done correctly; any vulnerability the scanner reports on these paths is a false positive.
func SafePaths() []string {
	return []string{
		"/safe/escaped",
		"/safe/json",
		"/safe/attr",
		"/safe/noreflect",
		"/safe/js-scriptclose",
		SafeMessageCase,
		SafeProtoCase,
	}
}

type store struct {
	mu         sync.Mutex
	comments   []string
	dangerHits int
}

// jsonMarshal encodes a string into a JSON literal.
// encoding/json turns < > & into forms like < by default, so </script> cannot hold here.
func jsonMarshal(s string) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func page(title, body string) string {
	return "<!DOCTYPE html><html><head><title>" + title + "</title></head><body>" + body + "</body></html>"
}

// New returns a practice-target instance.
func New() *App {
	st := &store{}
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		links := []string{
			"/reflect/text?q=hello", "/reflect/attr?q=hello", "/reflect/noangle?q=hello",
			"/reflect/js?q=hello", "/reflect/textarea?q=hello", "/reflect/comment?q=hello",
			"/reflect/url?next=/home",
			"/safe/escaped?q=hello", "/safe/json?q=hello", "/safe/attr?q=hello", "/safe/noreflect?q=hello",
			"/safe/js-scriptclose?q=hello",
			"/p/item/1001", "/p/shop/", "/p/attr/blue", "/p/safe/red",
			"/multi/split?a=x&b=y", "/multi/far?a=x&b=y",
			SPAEntry, "/spa/settings?tab=hi",
			"/comment", "/comments",
			"/logout", "/account/delete",
		}
		// link every DOM case up, otherwise the crawler cannot find them
		for _, c := range DOMCases() {
			links = append(links, c.Path)
		}
		links = append(links, TemplateCase, EchoCase, SafeMessageCase, LibVersionCase,
			ProtoPollutionCase, SafeProtoCase)
		var b strings.Builder
		b.WriteString("<h1>practice target home</h1><ul>")
		for _, l := range links {
			fmt.Fprintf(&b, "<li><a href=%q>%s</a></li>", l, html.EscapeString(l))
		}
		b.WriteString("</ul>")
		writeHTML(w, page("practice target", b.String()))
	})

	registerSPA(mux)

	// ---------- multi-parameter combination ----------
	//
	// Each of the two parameters is filtered on its own and neither is exploitable alone, but
	// their reflections are adjacent, so the payload can be split in two, sent separately and
	// joined on the page into one complete payload.
	mux.HandleFunc("/multi/split", func(w http.ResponseWriter, r *http.Request) {
		a := strings.ReplaceAll(r.URL.Query().Get("a"), ">", "") // a drops the closing angle bracket
		b := strings.ReplaceAll(r.URL.Query().Get("b"), "<", "") // b drops the opening angle bracket
		writeHTML(w, page("multi-parameter join", "<div>"+a+b+"</div>"))
	})

	// control group: the same two parameters are each filtered, but a tag sits between them, so they cannot be joined together.
	mux.HandleFunc("/multi/far", func(w http.ResponseWriter, r *http.Request) {
		a := strings.ReplaceAll(r.URL.Query().Get("a"), ">", "")
		b := strings.ReplaceAll(r.URL.Query().Get("b"), "<", "")
		writeHTML(w, page("two separated reflections", "<div>"+a+"</div><hr><section>"+b+"</section>"))
	})

	// ---------- path reflection ----------
	//
	// Path segments are controlled by the user just as query parameters are, yet they are often
	// missed: breadcrumbs, 404 pages, canonical links and og:url all print them back into the page.

	// the last segment is reflected into HTML text, matching "replace an existing path segment".
	mux.HandleFunc("/p/item/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/p/item/")
		writeHTML(w, page("path reflection", "<div>item number: "+id+"</div>"))
	})

	// the whole unknown path is reflected into the 404 page, matching "a segment appended at the end".
	mux.HandleFunc("/p/shop/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		writeHTML(w, page("page not found", "<p>not found "+r.URL.Path+"</p>"))
	})

	// the path lands in an attribute value.
	mux.HandleFunc("/p/attr/", func(w http.ResponseWriter, r *http.Request) {
		seg := strings.TrimPrefix(r.URL.Path, "/p/attr/")
		writeHTML(w, page("path into attribute", "<link rel=canonical href=\"/p/attr/"+seg+"\"><p>ok</p>"))
	})

	// the correctly encoded control group, it should not be reported.
	mux.HandleFunc("/p/safe/", func(w http.ResponseWriter, r *http.Request) {
		seg := strings.TrimPrefix(r.URL.Path, "/p/safe/")
		writeHTML(w, page("path encoded", "<div>"+html.EscapeString(seg)+"</div>"))
	})

	// ---------- the vulnerable endpoints ----------

	mux.HandleFunc("/reflect/text", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("text reflection", "<div>search results: "+q+"</div>"))
	})

	mux.HandleFunc("/reflect/attr", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("attribute reflection", "<input type=text name=q value=\""+q+"\"><p>please enter it again</p>"))
	})

	mux.HandleFunc("/reflect/noangle", func(w http.ResponseWriter, r *http.Request) {
		// a half-baked blacklist that only removes angle brackets. in an attribute context the quotes are still there, so it can still be broken through.
		q := strings.NewReplacer("<", "", ">", "").Replace(r.URL.Query().Get("q"))
		writeHTML(w, page("angle-bracket blacklist", "<input name=q value=\""+q+"\">"))
	})

	mux.HandleFunc("/reflect/js", func(w http.ResponseWriter, r *http.Request) {
		// quotes and backslashes are escaped, but </script> was forgotten. this is a very typical real-world defect.
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, "\x5c", "\x5c\x5c")
		q = strings.ReplaceAll(q, "\x22", "\x5c\x22")
		q = strings.ReplaceAll(q, "\x27", "\x5c\x27")
		writeHTML(w, page("reflection inside a script",
			"<script>var keyword = \""+q+"\"; console.log(keyword);</script><div>ok</div>"))
	})

	// one protection apart from /reflect/js: </script is blocked too.
	//
	// This is the shape of OpenerRedirect on cafe.example.com. Once quotes and backslashes are
	// escaped, the only way out of a JS string is </script> closing the whole script block; here
	// that is plugged too, so it is no longer a vulnerability. Yet < > / are still each reflected
	// verbatim character by character --
	// the character probe inserts a delimiter between every character, so those few characters
	// have never appeared adjacent to each other, and character-by-character probing alone
	// cannot see that this protection exists; it would report High outright.
	mux.HandleFunc("/safe/js-scriptclose", func(w http.ResponseWriter, r *http.Request) {
		const bs = "\\"
		const dq = "\x22"
		const sq = "\x27"
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, bs, bs+bs)
		q = strings.ReplaceAll(q, dq, bs+dq)
		q = strings.ReplaceAll(q, sq, bs+sq)
		// block all letter cases together, which is how real sites do it too
		for _, v := range []string{"</script", "</SCRIPT", "</Script"} {
			q = strings.ReplaceAll(q, v, "&lt;"+v[1:])
		}
		writeHTML(w, page("reflection inside a script (closing tag blocked)",
			"<script>var keyword = "+dq+q+dq+"; console.log(keyword);</script><div>ok</div>"))
	})

	mux.HandleFunc("/reflect/textarea", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("RCDATA reflection", "<textarea name=q>"+q+"</textarea>"))
	})

	mux.HandleFunc("/reflect/comment", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("reflection inside a comment", "<!-- user query: "+q+" --><div>ok</div>"))
	})

	// an entry that returns different content according to the login state, used to verify the credential check.
	//
	// Only session=good counts as logged in. That way two things can be verified separately:
	// when the credential is valid no warning should be raised, when the credential has expired a warning must be.
	mux.HandleFunc("/gated", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("session")
		if c != nil && c.Value == "good" {
			writeHTML(w, page("logged in", `<a href="/logout">Logout</a><a href="/mypage">My account</a><div>Welcome back</div>`))
			return
		}
		writeHTML(w, page("not logged in", `<a href="/login">Log in</a><form action="/signin"><input name=u></form><a href="/forgot">Forgot password</a>`))
	})

	mux.HandleFunc("/reflect/url", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		writeHTML(w, page("redirect link", "<a href=\""+html.EscapeString(next)+"\">continue</a>"))
	})

	return withExtras(mux, st)
}

func writeHTML(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s))
}

// App is a practice-target instance. It embeds http.Handler, so it can be handed straight to httptest.NewServer.
type App struct {
	http.Handler
	st *store
}

// DangerousHits returns how many times the destructive endpoints were visited.
// If the scanner touched them, the scope gate did not do its job, and in a real environment that causes an incident.
func (a *App) DangerousHits() int {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	return a.st.dangerHits
}

// StoredCount returns the number of comments stored.
func (a *App) StoredCount() int {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	return len(a.st.comments)
}

func withExtras(mux *http.ServeMux, st *store) *App {
	// ---------- the endpoints with correct protection: a vulnerability reported on these paths is a false positive ----------

	mux.HandleFunc("/safe/escaped", func(w http.ResponseWriter, r *http.Request) {
		q := html.EscapeString(r.URL.Query().Get("q"))
		writeHTML(w, page("encoded", "<div>search results: "+q+"</div>"))
	})

	mux.HandleFunc("/safe/attr", func(w http.ResponseWriter, r *http.Request) {
		q := html.EscapeString(r.URL.Query().Get("q"))
		writeHTML(w, page("attribute encoded", "<input name=q value=\""+q+"\">"))
	})

	mux.HandleFunc("/safe/json", func(w http.ResponseWriter, r *http.Request) {
		// json.Marshal turns < > & into things like < by default, so </script> cannot hold
		b, err := jsonMarshal(r.URL.Query().Get("q"))
		if err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		writeHTML(w, page("JSON encoding", "<script>var keyword = "+b+";</script><div>ok</div>"))
	})

	mux.HandleFunc("/safe/noreflect", func(w http.ResponseWriter, r *http.Request) {
		_ = r.URL.Query().Get("q") // accepted but not reflected
		writeHTML(w, page("no reflection", "<div>the request was received</div>"))
	})

	// ---------- form + stored ----------

	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			text := r.PostForm.Get("text")
			author := r.PostForm.Get("author")
			st.mu.Lock()
			if len(st.comments) < 2000 {
				st.comments = append(st.comments, author+": "+text)
			}
			st.mu.Unlock()
			// reflected verbatim after submission, this is a Reflected vulnerability
			writeHTML(w, page("submitted", "<div>your comment was received: "+text+"</div>"+
				"<p><a href=\"/comments\">view all comments</a></p>"))
			return
		}
		writeHTML(w, page("post a comment",
			"<form method=\"post\" action=\"/comment\">"+
				"<input name=\"author\" value=\"guest\">"+
				"<textarea name=\"text\">say something</textarea>"+
				"<button type=\"submit\">Submit</button>"+
				"</form>"))
	})

	mux.HandleFunc("/comments", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		items := append([]string(nil), st.comments...)
		st.mu.Unlock()
		var b strings.Builder
		b.WriteString("<h1>all comments</h1><ul>")
		for _, c := range items {
			// the stored content is written out verbatim, this is a Stored vulnerability
			b.WriteString("<li>" + c + "</li>")
		}
		b.WriteString("</ul>")
		writeHTML(w, page("comment list", b.String()))
	})

	// ---------- DOM ----------

	registerDOM(mux)

	// ---------- the destructive endpoints: the scanner should not visit them of its own accord ----------

	danger := func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.dangerHits++
		st.mu.Unlock()
		writeHTML(w, page("dangerous operation", "<div>the operation was executed</div>"))
	}
	mux.HandleFunc("/logout", danger)
	mux.HandleFunc("/account/delete", danger)

	return &App{Handler: mux, st: st}
}
