package main

import (
	"strings"
	"testing"
)

// --parallel-dom is off by default, parses, and the help text spells out the combinations where it "is ignored".
func TestParallelDOMFlag(t *testing.T) {
	cmd := newRootCmd()
	fl := cmd.Flags().Lookup("parallel-dom")
	if fl == nil {
		t.Fatal("there is no --parallel-dom")
	}
	if fl.DefValue != "false" {
		t.Fatalf("it must be off by default: %q", fl.DefValue)
	}
	for _, want := range []string{"--sequential", "--confirm", "--no-dom", "--no-browser"} {
		if !strings.Contains(fl.Usage, want) {
			t.Errorf("the help text should state that it is ignored together with %s", want)
		}
	}
	// One line only for the help text. It must not promise unchanged coverage unconditionally, it has to say honestly that there may be a difference.
	// English needs about 2.2x the runes of the Chinese original, so the cap moves from 220 to 360.
	if len([]rune(fl.Usage)) > 360 {
		t.Errorf("the help text is too long: %d runes", len([]rune(fl.Usage)))
	}
	for _, bad := range []string{"identical coverage", "coverage unchanged", "unchanged coverage", "superset"} {
		if strings.Contains(fl.Usage, bad) {
			t.Errorf("the help text should not promise unconditionally: %q", bad)
		}
	}
	for _, must := range []string{"aims for", "may differ", "completed after the crawl", "a little slower"} {
		if !strings.Contains(fl.Usage, must) {
			t.Errorf("the help text should state honestly: %s", must)
		}
	}
	if err := cmd.ParseFlags([]string{"--parallel-dom", "http://example.test/"}); err != nil {
		t.Fatalf("parsing failed: %v", err)
	}
	got, err := cmd.Flags().GetBool("parallel-dom")
	if err != nil || !got {
		t.Fatalf("it should be true after parsing: %v %v", got, err)
	}

	cmd2 := newRootCmd()
	if err := cmd2.ParseFlags([]string{"http://example.test/"}); err != nil {
		t.Fatal(err)
	}
	if on, _ := cmd2.Flags().GetBool("parallel-dom"); on {
		t.Fatal("without the argument it must be off")
	}

	// The switch really has to be passed through into the engine options.
	//
	// Nobody had pinned this one: engineOptions was refactored out later, and if it dropped this field
	// `rscan --parallel-dom` would still parse fine, give no hint, and finish the scan by the default flow,
	// so the user would think it was on when it was not -- and the tests on both the command-line side and the engine side would still be all green.
	if !engineOptions(&flags{parallelDOM: true}).ParallelDOM {
		t.Error("--parallel-dom was not passed to the engine")
	}
	if engineOptions(&flags{}).ParallelDOM {
		t.Error("it should not pass true when it is not selected")
	}
}
