//go:build all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

// emptyPathCaptureInterfaces keeps the real source startup/filter barrier in
// tests that inject generated packets into the caller-owned capture queue.
func emptyPathCaptureInterfaces(t *testing.T) func() []pcaptypes.PcapInterface {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "empty-source.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	// The offline adapter reopens the path; the file value supplies its name.
	return func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}
	}
}
