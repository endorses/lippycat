package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func sourceIntegrationCollect(dst *[]PacketInfo) func(context.Context, <-chan PacketInfo) error {
	return func(_ context.Context, packets <-chan PacketInfo) error {
		for packet := range packets {
			*dst = append(*dst, packet)
		}
		return nil
	}
}

func sourceIntegrationFrames(t *testing.T, link layers.LinkType, frames [][]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "physical.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, link))
	for i, frame := range frames {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 0), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, file.Close())
	return path
}

func TestOfflineSourceOrderArgumentsAndFreshPasses(t *testing.T) {
	first := writeTimestampedTestPCAPWithPayload(t, []timestampedPayload{
		{timestamp: time.Unix(20, 0), payload: "first"}, {timestamp: time.Unix(10, 0), payload: "backwards"},
	})
	second := writeTimestampedTestPCAPWithPayload(t, []timestampedPayload{{timestamp: time.Unix(5, 0), payload: "other"}})
	paths := []string{first, second, first}
	var priorEpoch string
	for pass := 0; pass < 2; pass++ {
		var got []PacketInfo
		var records atomic.Uint64
		var epoch string
		err := RunOfflineSourceOrderStream(t.Context(), paths, "", CaptureOptions{
			SourceNodeID: "finite-source-test", OnOriginalRecord: func() { records.Add(1) },
			OnCaptureActivation: func(value string) error { require.Empty(t, epoch); epoch = value; return nil },
		}, sourceIntegrationCollect(&got))
		require.NoError(t, err)
		require.NotEmpty(t, epoch)
		require.NotEqual(t, priorEpoch, epoch, "each explicit finite pass owns a fresh capture generation")
		priorEpoch = epoch
		require.EqualValues(t, 5, records.Load())
		require.Len(t, got, 5, "duplicate arguments and backwards records are retained")
		for i, want := range []struct {
			arg     uint32
			ordinal uint64
			seconds int64
			payload string
		}{
			{0, 0, 20, "first"}, {0, 1, 10, "backwards"}, {1, 0, 5, "other"}, {2, 0, 20, "first"}, {2, 1, 10, "backwards"},
		} {
			packet := got[i]
			require.Equal(t, want.seconds, packet.Packet.Metadata().Timestamp.Unix())
			require.Equal(t, want.payload, string(packet.Packet.ApplicationLayer().Payload()))
			require.Equal(t, paths[want.arg], packet.SourcePath)
			require.Equal(t, want.arg, packet.SourceIndex)
			require.Equal(t, want.ordinal, packet.SourceSequence)
			require.NotNil(t, packet.Provenance)
			require.Equal(t, want.ordinal, packet.Provenance.PhysicalOrdinal)
			require.Equal(t, want.arg, packet.Provenance.SourceIndex)
			require.Equal(t, epoch, packet.ObservationScope.CaptureEpoch())
			require.Equal(t, "finite-source-test", packet.ObservationScope.NodeID())
			arg, known := packet.ObservationScope.FileArgumentIndex()
			require.True(t, known)
			require.Equal(t, want.arg, arg)
		}
	}
}

func TestOfflineSourceOrderFinitePrefixAndLaterFailure(t *testing.T) {
	first := writeTimestampedTestPCAP(t, []time.Time{time.Unix(10, 0), time.Unix(9, 0)})
	for _, kind := range []string{"removed after activation", "malformed record"} {
		t.Run(kind, func(t *testing.T) {
			later := writeTimestampedTestPCAP(t, []time.Time{time.Unix(20, 0)})
			if kind == "malformed record" {
				raw, err := os.ReadFile(later)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(later, raw[:len(raw)-1], 0600))
			}
			var got []PacketInfo
			var originals atomic.Uint64
			options := CaptureOptions{SourceNodeID: "finite-source-test", OnOriginalRecord: func() { originals.Add(1) }}
			if kind == "removed after activation" {
				options.OnCaptureActivation = func(string) error { return os.Remove(later) }
			}
			err := RunOfflineSourceOrderStream(t.Context(), []string{first, later}, "", options, sourceIntegrationCollect(&got))
			require.Error(t, err)
			require.Len(t, got, 2, "a bad later argument cannot erase the accepted prefix")
			require.EqualValues(t, 2, originals.Load())
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(ctx, []string{first}, "", CaptureOptions{}, sourceIntegrationCollect(&got)))
	require.Len(t, got, 2, "EOF completes one pass rather than reopening the source")
}

func TestOfflineSourceOrderAllSourcesReadyBeforeActivation(t *testing.T) {
	first := writeTimestampedTestPCAP(t, []time.Time{time.Unix(10, 0)})
	invalid := filepath.Join(t.TempDir(), "bad-header.pcap")
	require.NoError(t, os.WriteFile(invalid, []byte("not a capture"), 0600))
	for _, later := range []string{filepath.Join(t.TempDir(), "missing.pcap"), invalid} {
		var originals atomic.Uint64
		var activated atomic.Bool
		var got []PacketInfo
		err := RunOfflineSourceOrderStream(t.Context(), []string{first, later}, "", CaptureOptions{
			SourceNodeID: "finite-source-test", OnOriginalRecord: func() { originals.Add(1) },
			OnCaptureActivation: func(string) error { activated.Store(true); return nil },
		}, sourceIntegrationCollect(&got))
		require.Error(t, err)
		require.False(t, activated.Load())
		require.Zero(t, originals.Load(), "header preflight does not observe physical records")
		require.Empty(t, got)
	}
}

func TestOfflineSourceOrderBackpressureAndCancellation(t *testing.T) {
	timestamps := make([]time.Time, 300)
	for i := range timestamps {
		timestamps[i] = time.Unix(int64(i), 0)
	}
	path := writeTimestampedTestPCAP(t, timestamps)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	blocked := make(chan struct{})
	secondRecord := make(chan struct{})
	var observed atomic.Uint64
	returned := make(chan error, 1)
	consumerJoined := make(chan struct{})
	go func() {
		returned <- RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{OnOriginalRecord: func() {
			if observed.Add(1) == 2 {
				close(secondRecord)
			}
		}}, func(ctx context.Context, packets <-chan PacketInfo) error {
			defer close(consumerJoined)
			select {
			case <-packets:
				close(blocked)
			case <-ctx.Done():
				return ctx.Err()
			}
			<-ctx.Done() // Deliberately stop receiving while the producer is backpressured.
			return ctx.Err()
		})
	}()
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("consumer did not receive first record")
	}
	select {
	case <-secondRecord:
	case <-time.After(5 * time.Second):
		t.Fatal("producer did not capture the backpressured successor")
	}
	cancel()
	select {
	case err := <-returned:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("backpressured source did not join")
	}
	select {
	case <-consumerJoined:
	default:
		t.Fatal("runner returned before consumer joined")
	}

	sentinel := errors.New("consumer rejected input")
	failed := make(chan error, 1)
	go func() {
		failed <- RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{}, func(_ context.Context, packets <-chan PacketInfo) error {
			<-packets
			return sentinel
		})
	}()
	select {
	case err := <-failed:
		require.ErrorIs(t, err, sentinel)
	case <-time.After(5 * time.Second):
		t.Fatal("consumer failure did not cancel and join producer")
	}

	// A gated consumer resumes normally: backpressure retains every captured
	// record rather than turning a full application queue into a capture drop.
	var got []PacketInfo
	resume := make(chan struct{})
	var captured atomic.Uint64
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{OnOriginalRecord: func() {
		if captured.Add(1) == 2 {
			close(resume)
		}
	}}, func(_ context.Context, packets <-chan PacketInfo) error {
		first := <-packets
		got = append(got, first)
		<-resume // The second physical record has been captured while receiving stops.
		for packet := range packets {
			got = append(got, packet)
		}
		return nil
	}))
	require.Len(t, got, len(timestamps))
	for i, packet := range got {
		require.Equal(t, uint64(i), packet.SourceSequence)
	}
}

func TestOfflineSourceOrderPhysicalObservationAndFragments(t *testing.T) {
	payload := []byte("INVITE sip:a@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	for _, ipv6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("ipv6-%t", ipv6), func(t *testing.T) {
			frames := udpFragmentFrames(t, ipv6, 5060, payload)
			path := sourceIntegrationFrames(t, layers.LinkTypeRaw, frames)
			var originals atomic.Uint64
			var excluded []PacketInfo
			require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "tcp", CaptureOptions{OnOriginalRecord: func() { originals.Add(1) }}, sourceIntegrationCollect(&excluded)))
			require.Empty(t, excluded)
			require.EqualValues(t, len(frames), originals.Load(), "original observation precedes BPF, including noninitial fragments")
			for _, reassemble := range []bool{false, true} {
				var got []PacketInfo
				originals.Store(0)
				require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "", CaptureOptions{ReassembleIPFragments: reassemble, OnOriginalRecord: func() { originals.Add(1) }}, sourceIntegrationCollect(&got)))
				require.EqualValues(t, len(frames), originals.Load())
				if reassemble {
					require.Len(t, got, 1)
					require.NotNil(t, got[0].Packet.Layer(layers.LayerTypeUDP))
					require.Equal(t, payload, got[0].Packet.Layer(layers.LayerTypeUDP).(*layers.UDP).Payload)
					require.EqualValues(t, 1, got[0].Provenance.PhysicalOrdinal)
				} else {
					require.Len(t, got, len(frames))
					for i, packet := range got {
						require.Equal(t, frames[i], packet.Packet.Data())
						require.EqualValues(t, i, packet.Provenance.PhysicalOrdinal)
					}
				}
			}
		})
	}
}

func TestOfflineSourceOrderFreezesTypedConfiguration(t *testing.T) {
	frame := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a@example.test SIP/2.0\r\n\r\n")), 6, 2, 12)
	path := sourceIntegrationFrames(t, layers.LinkTypeEthernet, [][]byte{frame, frame})
	config := &OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path, path}, "", CaptureOptions{ESPConfig: config}, func(_ context.Context, packets <-chan PacketInfo) error {
		// The consumer starts after ownership transfer. Mutation of the caller's
		// config must not affect either the current or the later argument.
		*config = OfflineESPConfig{Enabled: false, ICVSize: 8}
		for packet := range packets {
			got = append(got, packet)
		}
		return nil
	}))
	require.Len(t, got, 4)
	for _, packet := range got {
		require.NotNil(t, packet.Packet.Layer(layers.LayerTypeTCP))
	}
}

func TestOfflineSourceOrderExpiresESPContextAtCaptureHighWater(t *testing.T) {
	const spi = 0x7213ff
	const fragmentID = 42
	sip := []byte("INVITE sip:bob@example.com SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	body := []byte{0, 0x72, 0x13, 0xff, 1, 2, 3, 4, 5, 6, 7, 8}
	firstFragmentPayload := binary.BigEndian.AppendUint64(nil, uint64(spi)<<32)
	firstFragmentPayload = append(firstFragmentPayload, buildMinimalUDPHeader(5060, 5090, sip)...)
	scope := espCacheTestScope(t, nil)
	base := time.Unix(100, 0).UTC()
	for _, scenario := range []struct {
		name                string
		first, continuation []byte
		ttl                 time.Duration
		transport           gopacket.LayerType
	}{
		{
			name:         "SPI association",
			first:        buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, sip), 6, 2, 12),
			continuation: buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, body), 59, 2, 12),
			ttl:          5 * time.Minute,
			transport:    layers.LayerTypeTCP,
		},
		{
			name:         "fragment context",
			first:        espCacheFragmentPacket(t, firstFragmentPayload, 0, fragmentID, scope).Data(),
			continuation: espCacheFragmentPacket(t, body, 8, fragmentID, scope).Data(),
			ttl:          30 * time.Second,
			transport:    layers.LayerTypeUDP,
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			// The excluded record advances expiry, while a following continuation
			// retains its original, earlier physical timestamp and frame bytes.
			fresh := base.Add(scenario.ttl - time.Nanosecond)
			high := base.Add(scenario.ttl + time.Nanosecond)
			backwards := base.Add(time.Second)
			ipv4Ethernet := binary.BigEndian.AppendUint16(make([]byte, 12), uint16(layers.EthernetTypeIPv4))
			excluded := append(ipv4Ethernet, serializeSafetyIPv4(t, securityFragment(0, false, "excluded"))...)
			path := filepath.Join(t.TempDir(), "esp.pcap")
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for _, record := range []safetyRecord{{scenario.first, base}, {scenario.continuation, fresh}, {excluded, high}, {scenario.continuation, backwards}} {
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: record.time, CaptureLength: len(record.data), Length: len(record.data)}, record.data))
			}
			require.NoError(t, file.Close())
			config := &OfflineESPConfig{Enabled: true, ICVSize: 12}
			var got []PacketInfo
			var final time.Time
			var observed int
			require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "ip6", CaptureOptions{
				ReassembleIPFragments:        true,
				ESPConfig:                    config,
				OnOriginalRecord:             func() { observed++ },
				OnOfflineObservationComplete: func(at time.Time, _ bool) { final = at },
			}, sourceIntegrationCollect(&got)))
			require.Equal(t, 4, observed)
			require.Len(t, got, 3)
			require.NotNil(t, got[0].Packet.Layer(scenario.transport))
			require.NotNil(t, got[1].Packet.Layer(scenario.transport), "fresh continuation still uses confirmed context")
			require.Equal(t, fresh, got[1].ObservationTime)
			require.Nil(t, got[2].Packet.Layer(scenario.transport), "the older timestamp cannot restore expired ESP evidence")
			require.Equal(t, scenario.continuation, got[2].Packet.Data())
			if scenario.name == "fragment context" {
				require.True(t, got[0].Provenance.Derived)
				require.True(t, got[1].Provenance.Derived)
				require.Nil(t, got[1].OriginalRecord())
				// The removed fragment header and the synthetic UDP header
				// are both eight bytes. Length alone cannot detect this rewrite.
				require.Len(t, got[1].Packet.Data(), len(scenario.continuation))
				require.NotEqual(t, scenario.continuation, got[1].Packet.Data())
				require.False(t, got[2].Provenance.Derived, "expired context leaves the physical fragment unchanged")
			}
			require.Equal(t, backwards, got[2].Packet.Metadata().Timestamp)
			require.Equal(t, backwards, got[2].Provenance.OriginalCapture.Timestamp)
			require.Equal(t, high, got[2].ObservationTime)
			require.Equal(t, high, final)
		})
	}
}

func TestOfflineSourceOrderSourceBound(t *testing.T) {
	path := writeTimestampedTestPCAP(t, []time.Time{time.Unix(1, 0)})
	paths := make([]string, MaxOfflineSources)
	for i := range paths {
		paths[i] = path
	}
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), paths, "", CaptureOptions{}, sourceIntegrationCollect(&got)))
	require.Len(t, got, MaxOfflineSources)
	var observed atomic.Uint64
	called := false
	err := RunOfflineSourceOrderStream(t.Context(), append(paths, path), "", CaptureOptions{OnOriginalRecord: func() { observed.Add(1) }}, func(context.Context, <-chan PacketInfo) error { called = true; return nil })
	require.ErrorContains(t, err, "at most 64 sources")
	require.False(t, called)
	require.Zero(t, observed.Load())
}

func TestOfflineSourceOrderFreezesFamilySettingsBeforeActivation(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("ipv4_defrag.stale_age", "1h")
	viper.Set("ipv6_defrag.stale_age", "1h")
	payload := []byte("INVITE sip:a@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	var paths []string
	for _, ipv6 := range []bool{false, true} {
		paths = append(paths, sourceIntegrationFrames(t, layers.LinkTypeRaw, udpFragmentFrames(t, ipv6, 5060, payload)))
	}
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), paths, "", CaptureOptions{
		SourceNodeID: "frozen-source-test", ReassembleIPFragments: true,
		OnCaptureActivation: func(string) error {
			// Both families were resolved before activation; later argument opens
			// must not consult the mutable process configuration again.
			viper.Set("ipv4_defrag.stale_age", "invalid-after-activation")
			viper.Set("ipv6_defrag.stale_age", "invalid-after-activation")
			return nil
		},
	}, sourceIntegrationCollect(&got)))
	require.Len(t, got, 2)
	for _, packet := range got {
		require.Equal(t, payload, packet.Packet.Layer(layers.LayerTypeUDP).(*layers.UDP).Payload)
	}
}
