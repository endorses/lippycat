//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/stretchr/testify/require"
)

func TestNewRejectsInvalidTypedESPBeforePersistentState(t *testing.T) {
	for _, icv := range []int{-2, 1, 17, int(^uint(0) >> 1)} {
		root := filepath.Join(t.TempDir(), "persistent")
		h, err := New(Config{
			HunterID: "edge", ProcessorAddr: "processor:55555", ESPConfig: &capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: icv},
			ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: filepath.Join(root, "events"),
			DiskBufferEnabled: true, DiskBufferDir: filepath.Join(root, "overflow"),
			FilterPolicy: filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "authority.pem", StateFile: filepath.Join(root, "policy")},
		})
		require.Nil(t, h)
		require.ErrorContains(t, err, "ESP")
		_, statErr := os.Stat(root)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	}
}
