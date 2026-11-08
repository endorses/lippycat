//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/stretchr/testify/require"
)

func TestPacketSpoolResourcesFailBeforePersistentOwners(t *testing.T) {
	root := filepath.Join(t.TempDir(), "uncreated")
	config := Config{HunterID: "edge", ProcessorAddr: "processor:55555", EventSpoolDir: filepath.Join(root, "events"), FilterPolicy: filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "/not-read/authority.pem", StateFile: filepath.Join(root, "policy")}, Packets: packetforwarding.Config{Spool: packetforwarding.SpoolConfig{MaxBytes: 1}}}
	h, err := New(config)
	require.Nil(t, h)
	require.ErrorContains(t, err, "require reliable packet delivery")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
}
