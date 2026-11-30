//go:build tui || all

package tui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/endorses/lippycat/internal/pkg/tui/store"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func residentFilePacket() components.PacketDisplay {
	return components.PacketDisplay{Timestamp: time.Unix(900, 0), RawData: []byte{1, 2, 3}, Length: 3,
		FileFacts: &types.FilePacketFacts{Representation: types.FilePacketOriginal, Derived: true,
			OriginalCapture:  gopacket.CaptureInfo{Timestamp: time.Unix(100, 7).UTC(), CaptureLength: 3, Length: 456},
			OriginalLinkType: layers.LinkTypeNull}}
}

func TestResidentFileSavePathsPreservePhysicalRecord(t *testing.T) {
	for _, mode := range []string{"one-shot", "streaming", "marked"} {
		t.Run(mode, func(t *testing.T) {
			m := markedPacketModel(t)
			m.packetStore = store.NewPacketStore(5)
			packet := residentFilePacket()
			m.packetStore.AddPacket(packet)
			packet = m.packetStore.GetPacketsInOrder()[0]
			path := filepath.Join(t.TempDir(), "saved.pcap")
			switch mode {
			case "one-shot":
				result := runMarkedSave(t, m.startOneShotSave(path))
				require.NoError(t, result.Error)
				require.Equal(t, uint64(1), result.PacketsSaved)
			case "streaming":
				m.startStreamingSave(path)
				require.NotNil(t, m.activeWriter)
				require.Eventually(t, func() bool { return m.activeWriter.PacketCount() == 1 }, time.Second, time.Millisecond)
				result := runMarkedSave(t, m.stopStreamingSave())
				require.NoError(t, result.Error)
			case "marked":
				m.ensurePacketMarks()
				require.NoError(t, m.addPacketMarks([]components.PacketDisplay{packet}, false))
				result := runMarkedSave(t, m.startMarkedPacketExport(path))
				require.NoError(t, result.Error)
			}
			f, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			r, err := pcapgo.NewReader(f)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeNull, r.LinkType())
			raw, ci, err := r.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, packet.RawData, raw)
			require.Equal(t, packet.FileFacts.OriginalCapture, ci)
		})
	}
}

func TestResidentFileSaveRefusalsPreserveDestinationAndMarks(t *testing.T) {
	cases := map[string]func(*components.PacketDisplay){
		"missing":        func(p *components.PacketDisplay) { p.FileFacts.Context.TimestampMissing = true },
		"representative": func(p *components.PacketDisplay) { p.FileFacts.Representation = types.FilePacketRepresentative },
		"wide": func(p *components.PacketDisplay) {
			p.FileFacts.OriginalCapture.Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			m := markedPacketModel(t)
			m.packetStore = store.NewPacketStore(5)
			packet := residentFilePacket()
			change(&packet)
			m.packetStore.AddPacket(packet)
			packet = m.packetStore.GetPacketsInOrder()[0]
			path := filepath.Join(t.TempDir(), "existing.pcap")
			require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
			for _, cmd := range []func() SaveCompleteMsg{
				func() SaveCompleteMsg { return runMarkedSave(t, m.startOneShotSave(path)) },
				func() SaveCompleteMsg { return runMarkedSave(t, m.startStreamingSave(path)) },
			} {
				result := cmd()
				require.Error(t, result.Error)
				require.False(t, result.Success)
				raw, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, "original", string(raw))
				require.Nil(t, m.activeWriter)
			}
			m.ensurePacketMarks()
			good := residentFilePacket()
			good.CaptureID = 99
			require.NoError(t, m.addPacketMarks([]components.PacketDisplay{good}, false))
			before := clonePacketMarks(m.packetMarks.records)
			require.Error(t, m.addPacketMarks([]components.PacketDisplay{packet}, true))
			require.Equal(t, before, m.packetMarks.records)
		})
	}
}

func TestLateFileSaveRefusalStopsRecordingAndShowsError(t *testing.T) {
	m := markedPacketModel(t)
	m.packetStore = store.NewPacketStore(5)
	packet := residentFilePacket()
	m.packetStore.AddPacket(packet)
	m.startStreamingSave(filepath.Join(t.TempDir(), "stream.pcap"))
	require.NotNil(t, m.activeWriter)
	writer := m.activeWriter
	require.Eventually(t, func() bool { return writer.PacketCount() == 1 }, time.Second, time.Millisecond)
	packet.FileFacts.Context.TimestampMissing = true
	m.writeStreamingPacket(packet)
	require.Nil(t, m.activeWriter)
	require.False(t, m.uiState.StreamingSave)
	require.Contains(t, m.uiState.Toast.View(), "Recording stopped")
}

func TestNativeBridgeAndSharedDisplayAgreeOnFileFacts(t *testing.T) {
	for _, missing := range []bool{false, true} {
		raw := goldenUDPPacket(t, 53000, 53, []byte{0, 1, 2, 3})
		packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 7).UTC(), CaptureLength: len(raw), Length: len(raw) + 80}
		packet.Metadata().CaptureInfo = ci
		physical := ci
		if missing {
			physical.Timestamp = time.Time{}
		}
		p := &offline.PacketProvenance{SourcePath: "file.pcapng", SourceIndex: 2, PhysicalOrdinal: 10, LogicalSequence: 7,
			Context:         offline.CaptureContext{TimestampMissing: missing, SectionID: 3, InterfaceID: 4},
			OriginalCapture: physical, OriginalLinkType: layers.LinkTypeEthernet,
			EffectiveCapture: ci, EffectiveLinkType: layers.LinkTypeEthernet}
		info := capture.PacketInfo{Packet: packet, Provenance: p, LinkType: layers.LinkTypeEthernet, SourcePath: p.SourcePath}
		shared := capture.ConvertPacketToDisplay(info)
		bridge := convertEnvelope(captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay), NewCallTracker())
		require.Equal(t, shared.FileFacts, bridge.FileFacts)
		require.Equal(t, shared.RawData, bridge.RawData)
		require.Equal(t, shared.Length, bridge.Length)
	}
}

func TestBackgroundFileFactsOwnRecipeSnapshot(t *testing.T) {
	packet := residentFilePacket()
	packet.FileFacts.ViewRecipe = &packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	copy := cloneBackgroundPacket(packet)
	packet.FileFacts.ViewRecipe.Steps[0].Kind = packetview.ESPNULL
	require.Equal(t, packetview.VXLAN, copy.FileFacts.ViewRecipe.Steps[0].Kind)
}
