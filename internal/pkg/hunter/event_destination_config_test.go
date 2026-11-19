//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLiveEventConstructorCannotBypassReliableDestinationValidation(t *testing.T) {
	for _, profile := range []string{"", "reliable", "RELIABLE", "memory-only", "MEMORY_ONLY", "invalid"} {
		t.Run(profile, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "absent")
			h, err := New(Config{HunterID: "edge", ProcessorAddr: "receiver:55555", ForwardMode: "events", EventDeliveryProfile: profile, EventSpoolDir: filepath.Join(root, "events"), DiskBufferEnabled: true, DiskBufferDir: filepath.Join(root, "overflow")})
			require.Nil(t, h)
			require.Error(t, err)
			require.NoDirExists(t, root)
			if profile == "" || profile == "reliable" {
				require.ErrorContains(t, err, "explicit logical destination")
			} else {
				require.ErrorContains(t, err, "invalid event delivery profile")
			}
		})
	}
}
