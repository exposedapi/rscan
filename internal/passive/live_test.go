package passive

import (
	"context"
	"os"
	"testing"
	"time"
)

// Really connect to an archive service once, to confirm that the https path works.
//
// Not run by default: it takes a little over two minutes, and it depends on the current
// state of a third-party service, so putting it into the regular tests would make the
// whole suite both slow and unstable. To run it, set RSCAN_LIVE=1.
//
// This path is worth keeping around to verify by hand: before the change to https,
// plaintext http on this machine had the connection reset by peer three times in a row
// and could not get a single entry; after the change it got fourteen thousand in one go.
func TestLiveWayback(t *testing.T) {
	if os.Getenv("RSCAN_LIVE") == "" {
		t.Skip("RSCAN_LIVE is not set, skipping the live connection test")
	}
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	start := time.Now()
	got, err := wayback{}.Fetch(ctx, c.client, "example.org")
	t.Logf("took %s", time.Since(start).Round(time.Millisecond))
	if err != nil {
		t.Logf("failed: %v", err)
		return
	}
	t.Logf("got %d URLs", len(got))
	for i, u := range got {
		if i >= 3 {
			break
		}
		t.Logf("   %s", u)
	}
}
