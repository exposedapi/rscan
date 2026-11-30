package crawler

import (
	"os"
	"testing"
)

// Verify once against a real script. Skip if the file cannot be read, so it does not become a
// hard CI dependency.
func TestMineRealMiloJS(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("RSCAN_REAL_JS"))
	if err != nil {
		t.Skip("RSCAN_REAL_JS not given, skipping")
	}
	hs := MineMessageHandlers(string(b))
	t.Logf("mined %d message handlers", len(hs))
	for i, h := range hs {
		t.Logf("  #%d checks origin=%v  sinks=%v  fields=%v  risk hints=%v",
			i+1, h.ChecksOrigin, h.Sinks, h.Fields, h.Risky())
	}
}
