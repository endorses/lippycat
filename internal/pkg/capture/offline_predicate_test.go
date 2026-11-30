package capture

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestFiniteReaderIndependentCapturePredicates(t *testing.T) {
	frame := func(protocol byte, tagged bool) []byte {
		ether := make([]byte, 12)
		if tagged {
			ether = append(ether, 0x81, 0, 0, 1)
		}
		ether = append(ether, 8, 0)
		ip := make([]byte, 40)
		ip[0], ip[3], ip[8], ip[9], ip[32] = 0x45, 40, 64, protocol, 0x50
		if protocol == 17 {
			ip[25] = 20
		}
		return append(ether, ip...)
	}
	frames := [][]byte{frame(6, false), frame(17, false), frame(6, true), frame(17, true)}
	for _, tc := range []struct {
		name     string
		all, any []string
		ordinals []uint64
	}{
		{"independent remote branches", nil, []string{"vlan and udp", "tcp"}, []uint64{0, 3}},
		{"reverse remote branches", nil, []string{"tcp", "vlan and udp"}, []uint64{0, 3}},
		{"local and remote", []string{"ip"}, []string{"vlan and udp", "tcp"}, []uint64{0}},
		{"local IP excludes tagged frames", []string{"ip"}, []string{"vlan"}, nil},
		{"user expression retains its native order", []string{"(vlan and udp) or tcp"}, nil, []uint64{2, 3}},
		{"empty families", nil, nil, []uint64{0, 1, 2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ng := range []bool{false, true} {
				path := filepath.Join(t.TempDir(), "input")
				require.NoError(t, os.WriteFile(path, provenanceCapture(t, layers.LinkTypeEthernet, frames, ng, false), 0600))
				observed := 0
				options := CaptureOptions{OfflinePredicate: &bpfutil.Predicate{All: tc.all, Any: tc.any}, OnOriginalRecord: func() { observed++ }}
				require.NoError(t, ValidateOfflineSourceFilters(t.Context(), []string{path}, "", options))
				require.Zero(t, observed)
				var got []PacketInfo
				require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", options, sourceIntegrationCollect(&got)))
				require.Equal(t, len(frames), observed)
				var ordinals []uint64
				for _, packet := range got {
					ordinals = append(ordinals, packet.Provenance.PhysicalOrdinal)
				}
				require.Equal(t, tc.ordinals, ordinals)
			}
		})
	}
}

func TestEmptyOfflinePredicatePreservesUnknownNativeLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unknown.pcapng")
	const link = 65535
	require.NoError(t, os.WriteFile(path, readerTestNGCapture(binary.LittleEndian, nil, 0, link, 6, []uint64{1}, 60), 0600))
	options := CaptureOptions{OfflinePredicate: &bpfutil.Predicate{}}
	require.NoError(t, ValidateOfflineSourceFilters(t.Context(), []string{path}, "", options))
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", options, sourceIntegrationCollect(&got)))
	require.Len(t, got, 1)
	require.Equal(t, layers.LinkType(link), got[0].LinkType)
}

func TestGenericCaptureRejectsOfflinePredicate(t *testing.T) {
	err := validateTypedCaptureOptions([]CaptureOptions{{OfflinePredicate: &bpfutil.Predicate{Any: []string{"udp"}}}})
	require.ErrorContains(t, err, "require finite file capture")
}

func TestInvalidOfflinePredicateCannotActivateOrRead(t *testing.T) {
	path := sourceIntegrationFrames(t, layers.LinkTypeEthernet, [][]byte{make([]byte, 60)})
	for _, tc := range []struct {
		scalar string
		any    []string
	}{
		{"", []string{"tcp", "udp and PRIVATE ("}},
		{"", []string{"tcp", "tcp\x00PRIVATE"}},
		{"", []string{""}},
		{"len > 0", []string{"tcp"}},
	} {
		options := CaptureOptions{SourceNodeID: "edge", OfflinePredicate: &bpfutil.Predicate{Any: tc.any},
			OnOriginalRecord:    func() { t.Fatal("invalid policy observed a record") },
			OnCaptureActivation: func(string) error { t.Fatal("invalid policy activated capture"); return nil },
		}
		err := ValidateOfflineSourceFilters(t.Context(), []string{path}, tc.scalar, options)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "PRIVATE")
		err = RunOfflineSourceOrderStream(t.Context(), []string{path}, tc.scalar, options, func(context.Context, <-chan PacketInfo) error {
			t.Fatal("invalid policy started a consumer")
			return nil
		})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "PRIVATE")
	}
}
