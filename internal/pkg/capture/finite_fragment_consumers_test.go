//go:build all

package capture_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestFiniteHunterAndTapSeparateIdenticalFragmentIDsByVLAN(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[ipv6], func(t *testing.T) {
			// Both the first and the final fragment differ. Crossing VLANs would
			// yield a third syntactically valid UDP payload, so inspect the bytes.
			payloads := []string{"aaaaaaaaaaaaaaaa payload belongs to VLAN 10", "bbbbbbbbbbbbbbbb payload belongs to VLAN 20"}
			path := filepath.Join(t.TempDir(), "fragmented.pcapng")
			require.NoError(t, os.WriteFile(path, capture.OfflineFragmentVLANFixture(t, ipv6, []byte(payloads[0]), []byte(payloads[1])), 0600))
			check := func(t *testing.T, frames [][]byte) {
				t.Helper()
				require.Len(t, frames, 2)
				for i, frame := range frames {
					packet := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
					require.NotNil(t, packet.Layer(layers.LayerTypeDot1Q))
					require.EqualValues(t, 10*(i+1), packet.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q).VLANIdentifier)
					require.NotNil(t, packet.TransportLayer())
					require.Equal(t, payloads[i], string(packet.TransportLayer().LayerPayload()))
				}
			}
			t.Run("hunter", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				manager := huntercapture.New(huntercapture.Config{HunterID: "edge", OfflineFiles: []string{path}, BufferSize: 8, ReassembleIPFragments: true}, ctx)
				defer manager.Stop()
				require.NoError(t, manager.Start(nil))
				completion := manager.Completion()
				require.NoError(t, completion.Wait(ctx))
				var frames [][]byte
				for info := range manager.GetPacketBuffer().Receive() {
					frames = append(frames, bytes.Clone(info.Packet.Data()))
					info.ReleaseForwardingPayload()
				}
				check(t, frames)
			})
			t.Run("tap", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "edge-tap", ProtocolMode: "voip", OfflineFiles: []string{path}, BufferSize: 8, BatchSize: 2, BatchBuffer: 4})
				defer local.Stop()
				done := make(chan error, 1)
				go func() { done <- local.Start(ctx) }()
				var frames [][]byte
				for batch := range local.Batches() {
					for _, env := range batch.Envelopes {
						frames = append(frames, bytes.Clone(env.Data))
					}
					batch.RunAfterProcess()
				}
				require.NoError(t, <-done)
				check(t, frames)
			})
		})
	}
}
