package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSourceAdapterPreservesNativeReplayBeforeMetadataObservation(t *testing.T) {
	for _, tc := range []struct {
		name string
		info capture.PacketInfo
		kind pipeline.SourceKind
	}{
		{"live timestamp availability", capture.PacketInfo{ObservationTimeKnown: true, ObservationTime: time.Unix(100, 0)}, pipeline.SourceLiveCapture},
		{"explicit file", capture.PacketInfo{SourcePath: "native.pcapng", ObservationTimeKnown: true, ObservationTime: time.Unix(100, 0)}, pipeline.SourcePCAPReplay},
		{"physical file provenance", capture.PacketInfo{Provenance: &offline.PacketProvenance{}}, pipeline.SourcePCAPReplay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proc := newFilteredProcessor(&countingFilter{matched: true}, true)
			adapter := NewSourceAdapter(proc)
			defer adapter.Close()
			observer := &recordingMetadataObserver{}
			require.NoError(t, proc.SetMetadataObserver(observer))
			info := tc.info
			info.Packet = sipInvitePacket(t, "source-kind")
			info.Interface = "media-net"
			info.LinkType = layers.LinkTypeEthernet
			physical := time.Date(0, 1, 1, 0, 0, 0, 123, time.UTC)
			info.Packet.Metadata().Timestamp = physical
			result := adapter.ProcessPacketInfo(info)
			require.NotNil(t, result)
			defer result.Release()
			require.Len(t, observer.observed, 1)
			require.Len(t, observer.selected, 1)
			for _, observed := range []pipeline.SIPResult{observer.observed[0], observer.selected[0]} {
				require.NotNil(t, observed.Packet)
				require.Equal(t, tc.kind, observed.Packet.Source.Kind)
				require.Equal(t, info.SourcePath, observed.Packet.Source.InputFile)
				require.True(t, physical.Equal(observed.Packet.CaptureTime))
				require.True(t, physical.Equal(observed.Timestamp))
			}
		})
	}
}
