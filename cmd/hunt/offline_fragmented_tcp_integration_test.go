//go:build all

package hunt

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayPreservesFragmentedTCPOriginalsAtProcessor(t *testing.T) {
	testFragmentedTCPOriginalsReplay(t, nil, false)
}

func TestHuntVoIPReliableFileReplayPreservesFragmentedTCPOriginals(t *testing.T) {
	testFragmentedTCPOriginalsReplay(t, nil, true)
}

func TestHuntVoIPFileReplayPreservesFragmentedTCPOriginalsThroughRelays(t *testing.T) {
	testFragmentedTCPOriginalsReplayThroughRelays(t, false)
}

func TestHuntVoIPReliableFileReplayPreservesFragmentedTCPOriginalsThroughRelays(t *testing.T) {
	testFragmentedTCPOriginalsReplayThroughRelays(t, true)
}

func testFragmentedTCPOriginalsReplayThroughRelays(t *testing.T, reliable bool) {
	t.Helper()
	for _, relays := range [][]string{{"fragmented-tcp-near"}, {"fragmented-tcp-near", "fragmented-tcp-far"}} {
		t.Run(fmt.Sprintf("%d relays", len(relays)), func(t *testing.T) {
			testFragmentedTCPOriginalsReplay(t, relays, reliable)
		})
	}
}

func testFragmentedTCPOriginalsReplay(t *testing.T, relayIDs []string, reliable bool) {
	t.Helper()
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{name: "IPv4"}, {name: "IPv6", ipv6: true}} {
		t.Run(family.name, func(t *testing.T) {
			dir := t.TempDir()
			input, output, calls := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap"), filepath.Join(dir, "calls")
			originals, fallback, fallbackAt := writeFragmentedTCPReplayFixture(t, input, family.ipv6)
			trust, ids := fragmentRelayTrust(t, append([]string{tcpReplayHunter, tcpReplayCentral}, relayIDs...)...)
			cfg := fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, ids[tcpReplayCentral])
			cfg.WriteFile = output
			cfg.PcapWriterConfig = processor.DefaultPcapWriterConfig()
			cfg.PcapWriterConfig.Enabled, cfg.PcapWriterConfig.OutputDir = true, calls
			args := []string{"--tls-ca=" + trust, "--batch-size=2"}
			var origin packetspool.Config
			if reliable {
				terminal := ids[tcpReplayCentral]
				args = append(args, "--packet-delivery-profile=reliable")
				if len(relayIDs) == 0 {
					origin = configureReliableFragmentReplay(t, &cfg, dir, tcpReplayHunter, terminal.cert, terminal.key)
				} else {
					origin = initializeCentralFragmentOrigin(t, dir, tcpReplayHunter, tcpReplayCentral, terminal.cert)
					cfg.PacketCustody = terminalFragmentStore(t, dir, tcpReplayCentral, terminal)
					args = append(args, "--packet-ack-scope=central")
				}
			}
			filters := []*management.Filter{{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true}}
			terminalFilters := filters
			if len(relayIDs) != 0 {
				cfg.RelayOrigins = map[string][]string{relayIDs[0]: {tcpReplayHunter}}
				terminalFilters = nil
			}
			p, err := processor.New(cfg)
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p, terminalFilters...)
			relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, p.ListenAddr(), ids, relayIDs, filters...)
			hunter := ids[tcpReplayHunter]
			passes := 2
			runVoIPFileReplay(t, tcpReplayHunter, upstream, input, hunter.cert, hunter.key, passes, append(args, "--preserve-fragmented-tcp-originals")...)
			if reliable {
				// Reopen the prepared origin without the flag. The selected
				// profile must follow the spool before any input begins.
				spool, err := packetspool.Open(origin)
				require.NoError(t, err)
				require.True(t, spool.Status().RetirementConfirmed)
				require.NoError(t, spool.RotateCaptureEpoch(t.Context(), "reopened-fragmented-tcp-pass"))
				require.NoError(t, spool.Close())
				runVoIPFileReplay(t, tcpReplayHunter, upstream, input, hunter.cert, hunter.key, 1, args...)
				passes++
			}
			require.EqualValues(t, passes*2, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			if len(relays) != 0 {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				reports := status.GetProcessorStats().GetPacketBatchReports().GetReports()
				require.Len(t, reports, 1)
				require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, reports[0].GetIngress())
				require.Equal(t, relayIDs[0], reports[0].GetPeerId())
				require.Equal(t, tcpReplayHunter, reports[0].GetSourceId())
				for _, relay := range relays {
					require.Zero(t, relay.node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
					status, err := relay.node.GetHunterStatus(t.Context(), &management.StatusRequest{})
					require.NoError(t, err)
					require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
				}
			}
			require.Equal(t, passes, checkFragmentedTCPReplayOutput(t, output, originals, fallback, fallbackAt))
			paths, err := filepath.Glob(filepath.Join(calls, "*.pcap"))
			require.NoError(t, err)
			var callPasses int
			for _, path := range paths {
				callPasses += checkFragmentedTCPReplayOutput(t, path, originals, fallback, fallbackAt)
			}
			require.Equal(t, passes, callPasses)
			if reliable {
				status, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				receiver := status.GetProcessorStats().GetRawPackets().GetReceiver()
				require.EqualValues(t, passes*2, receiver.GetCommittedPacketProducts())
				require.EqualValues(t, passes*2, receiver.GetCheckpointedPacketProducts())
				for i := len(relays) - 1; i >= 0; i-- {
					relays[i].join()
				}
				join()

				spool, err := packetspool.Open(origin)
				require.NoError(t, err)
				defer func() { require.NoError(t, spool.Close()) }()
				require.Equal(t, packetwire.OfflineTCPFragmentOriginalsVersion, spool.OfflineTCPOriginalsVersion())
				state := spool.Status()
				require.Positive(t, state.LastSequence)
				require.Equal(t, state.LastSequence, state.AckedSequence)
				require.True(t, state.RetirementConfirmed)
				require.Zero(t, state.PendingRecords)

				store, err := packetreceipt.Open(cfg.PacketCustody.Store)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Close()) }()
				require.Equal(t, packetwire.OfflineTCPFragmentOriginalsVersion, store.OfflineTCPOriginalsVersion())
				require.Equal(t, passes, store.Stats().Sessions)
				require.Zero(t, store.Stats().PendingRecords)
			}
		})
	}
}

func TestHuntVoIPFileReplayFragmentedTCPOriginalsRefuseLegacyPacketRelay(t *testing.T) {
	const relayID = "fragmented-tcp-relay"
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	writeFragmentedTCPReplayFixture(t, input, false)
	trust, ids := fragmentRelayTrust(t, tcpReplayHunter, tcpReplayCentral, relayID)
	legacy, peer := startLegacyTCPReplayProcessorWithProfile(t, trust, ids[tcpReplayCentral], packetwire.OfflineTCPOriginalsVersion)
	relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, legacy, ids, []string{relayID})
	select {
	case <-peer.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not establish the ordinary upstream packet stream")
	}
	require.Eventually(t, func() bool {
		status, err := relays[0].node.GetHunterStatus(t.Context(), &management.StatusRequest{})
		route := status.GetProcessorStats().GetUpstreamRoute()
		return err == nil && route.GetConnected() && route.GetUpstreamProcessorId() == tcpReplayCentral
	}, time.Second, time.Millisecond, "relay did not publish its base v1 packet registration")
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, peer.offer.Load())
	hunter := ids[tcpReplayHunter]
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	child := voipFileReplayCommand(ctx, tcpReplayHunter, upstream, input, hunter.cert, hunter.key, 1,
		"--tls-ca="+trust, "--preserve-fragmented-tcp-originals", "--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	log := interruptReplayOnRefusal(t, ctx, cancel, child, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	require.NotContains(t, log, "Hunter started successfully")
	require.Zero(t, peer.replayOpens.Load())
	require.Zero(t, peer.payloads.Load())
	assertNoTCPReplayProducts(t, relays[0].node)
}

func TestHuntVoIPReliableFileReplayFragmentedTCPOriginalsRequireDelegation(t *testing.T) {
	const relayID = "fragmented-tcp-reliable-relay"
	dir := t.TempDir()
	input := filepath.Join(dir, "input.pcap")
	writeFragmentedTCPReplayFixture(t, input, false)
	trust, ids := fragmentRelayTrust(t, tcpReplayHunter, tcpReplayCentral, relayID)
	terminal := ids[tcpReplayCentral]
	origin := initializeCentralFragmentOrigin(t, dir, tcpReplayHunter, tcpReplayCentral, terminal.cert)
	cfg := fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, terminal)
	cfg.PacketCustody = terminalFragmentStore(t, dir, tcpReplayCentral, terminal)
	cfg.RelayOrigins = map[string][]string{relayID: {"another-origin"}}
	central, err := processor.New(cfg)
	require.NoError(t, err)
	startVoIPReplayProcessor(t, central)
	relays, upstream := startFragmentReplayRelays(t, dir, trust, tcpReplayHunter, central.ListenAddr(), ids, []string{relayID})
	hunter := ids[tcpReplayHunter]
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	child := voipFileReplayCommand(ctx, tcpReplayHunter, upstream, input, hunter.cert, hunter.key, 1,
		"--tls-ca="+trust, "--packet-delivery-profile=reliable", "--packet-ack-scope=central", "--preserve-fragmented-tcp-originals",
		"--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	log := interruptReplayOnRefusal(t, ctx, cancel, child, "reliable raw relay origin delegation rejected")
	require.NotContains(t, log, "Hunter started successfully")
	assertNoTCPReplayProducts(t, central, relays[0].node)
	spool, err := packetspool.Open(origin)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	require.Zero(t, spool.Status().LastSequence)
	require.Zero(t, spool.Status().PendingRecords)
}

func TestHuntVoIPFileReplayFragmentedTCPOriginalsCarryReassembledUDP(t *testing.T) {
	dir := t.TempDir()
	input, output := filepath.Join(dir, "udp.pcap"), filepath.Join(dir, "output.pcap")
	f, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	fragments := eventfixture.SIPFragmentFrames(t, true, 70, "selected")
	at := time.Unix(1_700_000_000, 421)
	for i, frame := range fragments {
		info := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i)), CaptureLength: len(frame), Length: len(frame)}
		require.NoError(t, writer.WritePacket(info, frame))
	}
	require.NoError(t, f.Close())
	trust, ids := fragmentRelayTrust(t, tcpReplayHunter, tcpReplayCentral)
	cfg := fragmentRelayNodeConfig(dir, trust, tcpReplayCentral, ids[tcpReplayCentral])
	cfg.WriteFile = output
	p, err := processor.New(cfg)
	require.NoError(t, err)
	startVoIPReplayProcessor(t, p, &management.Filter{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
	hunter := ids[tcpReplayHunter]
	runVoIPFileReplay(t, tcpReplayHunter, p.ListenAddr(), input, hunter.cert, hunter.key, 1,
		"--tls-ca="+trust, "--preserve-fragmented-tcp-originals")
	require.EqualValues(t, 1, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	result, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, result.Close()) }()
	reader, err := pcapgo.NewReader(result)
	require.NoError(t, err)
	frame, info, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, at.Add(1).UnixNano(), info.Timestamp.UnixNano())
	packet := gopacket.NewPacket(frame, reader.LinkType(), gopacket.Default)
	require.Nil(t, packet.ErrorLayer())
	udp, ok := packet.TransportLayer().(*layers.UDP)
	require.True(t, ok)
	require.Contains(t, string(udp.Payload), "Call-ID: selected-fragmented")
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func writeFragmentedTCPReplayFixture(t *testing.T, path string, ipv6 bool) ([]tcpReplayRecord, []byte, time.Time) {
	t.Helper()
	const callID = "fragmented-tcp-replay"
	const sequence = 100
	initial := eventfixture.DialogMessage("selected", callID, "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-1", "1 INVITE", "", "")
	selected := eventfixture.DialogMessage("selected", callID, "UPDATE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-2", "2 UPDATE", "", "")
	excluded := eventfixture.DialogMessage("excluded", "excluded-neighbor", "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-other", "1 INVITE", "", "")
	firstCut, lastCut := len(initial)/3, 2*len(initial)/3
	first := eventfixture.TCPFragmentFrames(t, ipv6, 42, sequence, initial[:firstCut])
	middle := eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 43, sequence+uint32(firstCut), initial[firstCut:lastCut])
	last := eventfixture.TCPFragmentFrames(t, ipv6, 44, sequence+uint32(lastCut), initial[lastCut:])
	coalesced := eventfixture.TCPFragmentFrames(t, ipv6, 45, sequence+uint32(len(initial)), append(bytes.Clone(selected), excluded...))
	f, err := os.Create(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	at := time.Unix(1_700_000_000, 942_143_567)
	var records []tcpReplayRecord
	// The last TCP byte is available before the gap in the middle is filled.
	for i, frame := range [][]byte{first[1], last[1], first[0], last[0], middle, coalesced[1], coalesced[0]} {
		capturedAt := at.Add(time.Duration(i) * time.Millisecond)
		if i == 3 {
			capturedAt = at.Add(-time.Millisecond)
		}
		info := gopacket.CaptureInfo{Timestamp: capturedAt, CaptureLength: len(frame), Length: len(frame)}
		require.NoError(t, writer.WritePacket(info, frame))
		records = append(records, tcpReplayRecord{data: frame, info: info})
	}
	return records[:5], selected, records[6].info.Timestamp
}

func checkFragmentedTCPReplayOutput(t *testing.T, path string, originals []tcpReplayRecord, fallback []byte, fallbackAt time.Time) int {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	perPass := len(originals) + 1
	for i := 0; ; i++ {
		frame, info, err := r.ReadPacketData()
		if err == io.EOF {
			require.Zero(t, i%perPass, "incomplete pass in %s", path)
			return i / perPass
		}
		require.NoError(t, err)
		index := i % perPass
		if index < len(originals) {
			want := originals[index]
			require.Equal(t, want.data, frame, "physical record %d", index)
			require.Equal(t, want.info.Timestamp.UnixNano(), info.Timestamp.UnixNano())
			require.Equal(t, want.info.CaptureLength, info.CaptureLength)
			require.Equal(t, want.info.Length, info.Length)
			continue
		}
		require.Equal(t, fallbackAt.UnixNano(), info.Timestamp.UnixNano())
		packet := gopacket.NewPacket(frame, r.LinkType(), gopacket.Default)
		require.Nil(t, packet.ErrorLayer())
		tcp, ok := packet.TransportLayer().(*layers.TCP)
		require.True(t, ok)
		require.Equal(t, fallback, tcp.Payload)
	}
}
