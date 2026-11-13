//go:build hunter || tap || all

package http

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHTTPHunterPhysicalContextContradictionsRefuseInterpretation(t *testing.T) {
	for _, kind := range []string{"source-stamp", "interface", "file", "prefix"} {
		t.Run(kind, func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
			info := hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
			scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", InterfaceName: "eth0", InputFile: "one.pcap"})
			require.NoError(t, err)
			info.ObservationScope = scope
			info.SourcePath = "one.pcap"
			switch kind {
			case "source-stamp":
				other, err := observationscope.New(observationscope.Facts{NodeID: "another", InterfaceName: "eth0", InputFile: "one.pcap"})
				require.NoError(t, err)
				capture.StampObservationScope(info.Packet, other)
			case "interface":
				info.Interface = "eth1"
			case "file":
				info.SourcePath = "two.pcap"
			case "prefix":
				tag, err := observationscope.NewVLANLayer(0x8100, 7)
				require.NoError(t, err)
				info.NativeEncapsulationScope, err = observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{tag}})
				require.NoError(t, err)
			}
			p.ProcessPacket(info)
			p.Close()
			require.Empty(t, provider.wire())
			require.EqualValues(t, 1, p.GetBufferStats().LostPackets)
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterKeyKeepsCheckedOrderedPrefix(t *testing.T) {
	info := hunterHTTPTestPacket(t, false, 100, true, "")
	first, err := httpHunterPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.NoError(t, err)
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeDot1Q}, &layers.Dot1Q{VLANIdentifier: 7, Type: layers.EthernetTypeIPv4}, gopacket.Payload(info.Packet.Data())))
	info.Packet = gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	info.LinkType = layers.LinkTypeEthernet
	info.Packet.Metadata().CaptureLength = len(buffer.Bytes())
	info.Packet.Metadata().Length = len(buffer.Bytes())
	second, err := httpHunterPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.NoError(t, err)
	require.Equal(t, first.Scope, second.Scope)
	require.Equal(t, first.Flow, second.Flow)
	require.NotEqual(t, first.Prefix, second.Prefix)
}

func TestHTTPHunterUnknownInterpretationPreservesIndependentOriginal(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.independent = true
	p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
	info := hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	info.Interface = ""
	p.ProcessPacket(info)
	p.Close()
	require.Equal(t, [][]byte{info.Packet.Data()}, provider.wire())
	require.Zero(t, p.GetBufferStats().LostPackets)
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterNativePagesShareAggregateAllowance(t *testing.T) {
	cfg := hunterHTTPTestConfig()
	p := hunterHTTPTestProcessor(t, newHunterHTTPTestProvider(), nil, cfg)
	initial := p.GetBufferStats().RetainedBytes
	require.Equal(t, HTTPHunterProcessorFixedReservation(cfg), initial)
	require.Same(t, p, p.factory.PageRetention())
	require.True(t, p.ReservePages(1, nil))
	require.Equal(t, initial+uint64(reassembly.PageRetentionBytes(1)), p.GetBufferStats().RetainedBytes)
	p.ReleasePages(1, nil)
	held := cfg.Buffer.MaxBytes - initial
	require.True(t, p.store.reserveGlobal(held))
	require.False(t, p.ReservePages(1, nil))
	p.store.releaseGlobal(held)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterRecordedFinalProgressExpiresBeforeEOF(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	at := time.Unix(100, 0)
	info := httpReplayAt(hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed."), at, at)
	p.ProcessPacket(info)
	final := at.Add(time.Minute)
	require.NoError(t, p.RecordFinalReplayObservation(final))
	p.FinishCapture()
	require.Equal(t, final, p.highWater)
	require.Empty(t, provider.wire())
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

type httpRefusedPublication struct {
	*hunterHTTPTestProvider
	failure error
}

func (p *httpRefusedPublication) SelectHTTPOriginalOwners(snapshot HTTPSelectionSnapshot, owners []HTTPOwnerSelection, limit int) (HTTPSelectedContribution, error) {
	selected, err := p.hunterHTTPTestProvider.SelectHTTPOriginalOwners(snapshot, owners, limit)
	if selected.ForwardRetained != nil {
		selected.ForwardRetained = func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error { return p.failure }
	}
	return selected, err
}
func TestHTTPHunterPublicationRefusalSeparatesSelectionAndLoss(t *testing.T) {
	for _, selection := range []bool{false, true} {
		t.Run(fmt.Sprint(selection), func(t *testing.T) {
			failure := errors.New("publisher quota")
			if selection {
				failure = errors.Join(ErrHTTPSelectionRejected, failure)
			}
			provider := &httpRefusedPublication{hunterHTTPTestProvider: newHunterHTTPTestProvider(), failure: failure}
			p, err := NewHTTPPacketProcessor(context.Background(), provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
			require.NoError(t, err)
			t.Cleanup(p.Close)
			p.ProcessPacket(hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"))
			p.FinishCapture()
			require.Zero(t, p.GetBufferStats().ForwardedPackets)
			if selection {
				require.Zero(t, p.GetBufferStats().LostPackets)
			} else {
				require.EqualValues(t, 1, p.GetBufferStats().LostPackets)
			}
			require.Zero(t, p.GetBufferStats().LeasedPackets, "an erroring publisher cannot strand the transferred lease")
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterProcessorRejectsUnrepresentableFixedReservation(t *testing.T) {
	cfg := hunterHTTPTestConfig()
	cfg.Reassembly.ShardCount, cfg.Reassembly.MaxBufferedPagesTotal = math.MaxInt, math.MaxInt
	require.Error(t, cfg.Validate())
}

func TestHTTPHunterMissingReplayTimeDoesNotPinYearOne(t *testing.T) {
	p, provider, _, _ := newHTTPReplayClockProcessor(t)
	info := hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.")
	info.SourcePath = "unknown-time.pcap"
	info.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
	info.Packet.Metadata().Timestamp = time.Time{}
	p.ProcessPacket(info)
	require.False(t, p.highWaterKnown)
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, p.AdvanceReplayObservation(at))
	require.Equal(t, at, p.highWater)
	require.Equal(t, 1, p.GetBufferStats().ActiveSessions)
	require.NoError(t, p.AdvanceReplayObservation(at.Add(time.Minute)))
	p.FinishCapture()
	require.Empty(t, provider.wire())
	require.Zero(t, p.GetBufferStats().ActiveSessions, "expiry must close an unknown-born native generation even before Go-zero")
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
