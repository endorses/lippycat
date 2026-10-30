//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/stretchr/testify/require"
)

func TestNewRejectsNegativeEventSpoolAgeBeforePersistentState(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	root := filepath.Join(t.TempDir(), "persistent")
	h, err := New(Config{
		HunterID: "edge", ProcessorAddr: "processor:55555", EventSpoolMaxAge: -time.Nanosecond,
		ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: filepath.Join(root, "events"),
		DiskBufferEnabled: true, DiskBufferDir: filepath.Join(root, "overflow"),
		FilterPolicy: filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "authority.pem", StateFile: filepath.Join(root, "policy")},
	})
	require.Nil(t, h)
	require.ErrorContains(t, err, "hunter.events.spool.max_age")
	_, statErr := os.Stat(root)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}
