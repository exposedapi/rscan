package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// A truncated reflection must not be taken for "protection holds".
//
// This one guards against a real failure: five bounty targets had 684 reflections in total, 100%
// of them judged "encoded", and the report gave 0 findings. Tracing it down, the root cause was
// that the verdict had merged two separate things --
// "the probe did not come back whole" (we did not see clearly) and "the characters were encoded"
// (the protection did its job).
// Length limits on parameters are far too common on real sites, and the full probe of over two
// hundred characters often does not come back in full.
func TestTruncatedReflectionStillReported(t *testing.T) {
	truncate := func(n int) func(string) string {
		return func(q string) string {
			if len(q) > n {
				q = q[:n]
			}
			return q
		}
	}
	entity := func(q string) string {
		out := ""
		for i := 0; i < len(q); i++ {
			switch q[i] {
			case '<':
				out += "&lt;"
			case '>':
				out += "&gt;"
			case '"':
				out += "&quot;"
			case '\'':
				out += "&#39;"
			default:
				out += string(q[i])
			}
		}
		return out
	}

	cases := []struct {
		name         string
		transform    func(string) string
		wantFeasible bool
		wantPartial  bool
	}{
		{"reflected verbatim", func(q string) string { return q }, true, false},
		{"truncated to 40 characters", truncate(40), true, false},
		{"truncated to 100 characters", truncate(100), true, false},
		{"all entity-encoded", entity, false, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, "<html><body><div>%s</div></body></html>",
					c.transform(r.URL.Query().Get("q")))
			}))
			defer srv.Close()

			cfg := config.Default()
			cfg.Targets = []string{srv.URL + "/"}
			cfg.RateLimit = 0
			if err := cfg.Compile(); err != nil {
				t.Fatal(err)
			}
			sc := New(cfg, httpx.New(cfg), nil)
			p := &model.InjectionPoint{
				Base: &model.Request{Method: "GET", URL: srv.URL + "/",
					Params: map[string][]string{"q": {"x"}}},
				Location: model.LocQuery, Name: "q",
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			res := sc.probePoint(ctx, p)
			if res.reflected == 0 {
				t.Fatal("should have detected a reflection")
			}
			if res.feasible != c.wantFeasible {
				t.Errorf("exploitability verdict = %v, want %v (verdict text: %s)",
					res.feasible, c.wantFeasible, describeRecon(res))
			}
			if res.partial != c.wantPartial {
				t.Errorf("incomplete-reflection verdict = %v, want %v", res.partial, c.wantPartial)
			}
			t.Logf("%s -> %s", c.name, describeRecon(res))
		})
	}
}
