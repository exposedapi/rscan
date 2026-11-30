package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/hosts"
)

// The hosts that --max-hosts drops after the wildcard expansion must be named explicitly.
//
// Reporting only a count leaves the user unable to tell which hosts were dropped, and therefore
// unable to decide whether to raise the cap or to scan one of them on its own with --scope.
//
// This only does the "naming", never the "choosing": which hosts are kept is still the original
// order of the liveness results, not one byte changed.
// A real measurement of one portal scan showed 37% of the crawl events coming from those small
// hosts outside the ones that had been picked, and sorting by a score built from the title or the
// status code pushes exactly that batch of untitled small hosts - the ones that deliver - to the
// back.

func mkDropHosts(n int) []hosts.Host {
	var out []hosts.Host
	for i := 0; i < n; i++ {
		out = append(out, hosts.Host{
			Name: fmt.Sprintf("h%03d.example.com", i), BaseURL: fmt.Sprintf("https://h%03d.example.com/", i),
			Status: 200, Alive: true,
		})
	}
	return out
}

func hostNames(hs []hosts.Host) string {
	var ns []string
	for _, h := range hs {
		ns = append(ns, h.Name)
	}
	return strings.Join(ns, ",")
}

// control case: the hosts kept are exactly the same as the old live[:max] (content and order), and
// what is dropped is the ones after it.
func TestSplitHostsByMaxKeepsExactlyTheOldPrefix(t *testing.T) {
	live := mkDropHosts(10)
	old := append([]hosts.Host(nil), live[:4]...) // the old approach: live[:MaxHosts]

	keep, dropped := splitHostsByMax(live, 4)
	if hostNames(keep) != hostNames(old) {
		t.Errorf("the hosts kept changed:\n  before %s\n  now %s", hostNames(old), hostNames(keep))
	}
	for i := range keep {
		if keep[i] != old[i] {
			t.Errorf("the content of host %d changed: %+v vs %+v", i, keep[i], old[i])
		}
	}
	want := "h004.example.com,h005.example.com,h006.example.com,h007.example.com,h008.example.com,h009.example.com"
	if strings.Join(dropped, ",") != want {
		t.Errorf("the dropped list is wrong:\n  want %s\n  got %s", want, strings.Join(dropped, ","))
	}
}

// Nothing is dropped when the cap is not exceeded or the cap is 0 (unlimited); what is kept is all
// of the original.
func TestSplitHostsByMaxDropsNothingWhenWithinLimit(t *testing.T) {
	live := mkDropHosts(5)
	for _, max := range []int{0, -1, 5, 6, 100} {
		keep, dropped := splitHostsByMax(live, max)
		if len(dropped) != 0 || hostNames(keep) != hostNames(live) {
			t.Errorf("max=%d should not drop hosts: keep=%d dropped=%v", max, len(keep), dropped)
		}
	}
}

// The input must not be tampered with: the list is a copy, and changing it does not touch the
// caller's host list.
func TestSplitHostsByMaxDoesNotAliasInput(t *testing.T) {
	live := mkDropHosts(6)
	_, dropped := splitHostsByMax(live, 2)
	dropped[0] = "changed"
	if live[2].Name != "h002.example.com" {
		t.Errorf("changing the list affected the original list: %s", live[2].Name)
	}
}

// The log names only the first 30 and says clearly how many more are not listed.
func TestLogDroppedHostsCapsNamesAndSaysHowManyMore(t *testing.T) {
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }

	var dropped []string
	for _, h := range mkDropHosts(75) {
		dropped = append(dropped, h.Name)
	}
	logDroppedHosts(logf, dropped)
	out := strings.Join(lines, "\n")

	if !strings.Contains(out, "h000.example.com") || !strings.Contains(out, "h029.example.com") {
		t.Errorf("the first 30 should be named:\n%s", out)
	}
	if strings.Contains(out, "h030.example.com") {
		t.Errorf("from the 31st on they should not be named:\n%s", out)
	}
	if !strings.Contains(out, "75") || !strings.Contains(out, "45 more") {
		t.Errorf("the total 75 and the 45 not listed must both be stated:\n%s", out)
	}
	if !strings.Contains(out, "hosts_dropped_names") {
		t.Errorf("it must point at the report field that holds the full list:\n%s", out)
	}
}

// With no more than 30 all of them are named, with no "more".
func TestLogDroppedHostsListsAllWhenFew(t *testing.T) {
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	logDroppedHosts(logf, []string{"a.example.com", "b.example.com"})
	out := strings.Join(lines, "\n")
	if !strings.Contains(out, "a.example.com") || !strings.Contains(out, "b.example.com") {
		t.Errorf("all of them should be named:\n%s", out)
	}
	if strings.Contains(out, "more") {
		t.Errorf("with no truncation it should not say more:\n%s", out)
	}
	lines = nil
	logDroppedHosts(logf, nil)
	if len(lines) != 0 {
		t.Errorf("with no dropped host it should not output anything: %v", lines)
	}
}
