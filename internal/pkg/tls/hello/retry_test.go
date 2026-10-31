package hello

import (
	"encoding/hex"
	"testing"
)

func TestRetryRandomRequiresExactMarker(t *testing.T) {
	random, err := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	if err != nil {
		t.Fatal(err)
	}
	if !IsRetryRandom(random) {
		t.Fatal("RFC marker not recognized")
	}
	for i := range random {
		changed := append([]byte(nil), random...)
		changed[i] ^= 1
		if IsRetryRandom(changed) {
			t.Fatalf("mutation %d recognized as retry", i)
		}
		if IsRetryRandom(random[:i]) {
			t.Fatalf("prefix %d recognized as retry", i)
		}
	}
	if IsRetryRandom(append(random, 0)) {
		t.Fatal("oversized marker accepted")
	}
}
