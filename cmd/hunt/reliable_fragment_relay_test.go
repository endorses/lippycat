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

type fragmentRelayIdentity struct{ cert, key string }

func fragmentRelayTrust(t *testing.T, ids ...string) (string, map[string]fragmentRelayIdentity) {
	t.Helper()
	var trust []byte
	identities := make(map[string]fragmentRelayIdentity, len(ids))
	for _, id := range ids {
		cert, key := voipReplayCertificate(t, t.TempDir(), id)
		identityPEM, err := os.ReadFile(cert)
		require.NoError(t, err)
		trust = append(trust, identityPEM...)
		identities[id] = fragmentRelayIdentity{cert: cert, key: key}
	}
	path := filepath.Join(t.TempDir(), "trust.pem")
	require.NoError(t, os.WriteFile(path, trust, 0600))
	return path, identities
}

type relayFragmentFrame struct {
	frame       []byte
	timestampNS int64
	length      int
	captured    int
}

func relayReplayGroups(t *testing.T) [][]byte {
	t.Helper()
	plainIPv4 := eventfixture.SIPFragmentFrames(t, false, 40, "relay4")
	plainIPv6 := eventfixture.SIPFragmentFrames(t, true, 41, "relay6")
	sip := eventfixture.DialogMessage("relay-vx", "relay-vx-fragmented", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-relay-x", "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
	inner, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, sip, time.Time{})
	require.NoError(t, err)
	outer := eventfixture.UDPFragmentFrames(t, true, 42, 4789, append([]byte{0x08, 0, 0, 0, 0, 0, 7, 0}, inner.Packet.Data()...))

	// Mix fragment contribution order across groups and go backwards in capture
	// time. Neither the relay nor durable replay should sort the exported frames.
	return [][]byte{plainIPv4[1], plainIPv4[0], plainIPv6[0], plainIPv6[1], outer[1], outer[0]}
}

func writeRelayFragmentReplay(t *testing.T, path string, frames [][]byte) []relayFragmentFrame {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	result := make([]relayFragmentFrame, len(frames))
	for i, frame := range frames {
		info := gopacket.CaptureInfo{Timestamp: time.Unix(1_700_000_000-int64(i), 923), Length: len(frame) + i, CaptureLength: len(frame)}
		require.NoError(t, writer.WritePacket(info, frame))
		result[i] = relayFragmentFrame{frame, info.Timestamp.UnixNano(), info.Length, info.CaptureLength}
	}
	return result
}

func readRelayFragmentReplay(t *testing.T, path string) []relayFragmentFrame {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
	var frames []relayFragmentFrame
	for {
		frame, info, err := reader.ReadPacketData()
		if err == io.EOF {
			return frames
		}
		require.NoError(t, err)
		frames = append(frames, relayFragmentFrame{frame, info.Timestamp.UnixNano(), info.Length, info.CaptureLength})
	}
}

func initializeCentralFragmentOrigin(t *testing.T, dir, hunterID, destinationID, trustedCert string) packetspool.Config {
	t.Helper()
	cfg := packetspool.Config{Directory: filepath.Join(dir, "origin"), SourceID: hunterID, DestinationID: destinationID, AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(cfg))
	configFile := filepath.Join(dir, "hunter.yaml")
	contents := fmt.Sprintf("hunter:\n  packets:\n    destination_id: %q\n    trusted_cert: %q\n    spool:\n      dir: %q\n      protection: private\n",
		destinationID, trustedCert, cfg.Directory)
	require.NoError(t, os.WriteFile(configFile, []byte(contents), 0600))
	t.Setenv(voipReplayConfigEnvironment, configFile)
	return cfg
}

func fragmentRelayNodeConfig(dir, trust, id string, identity fragmentRelayIdentity) processor.Config {
	return processor.Config{ProcessorID: id, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true,
		TLSCAFile: trust, TLSCertFile: identity.cert, TLSKeyFile: identity.key, FilterFile: filepath.Join(dir, "filters-"+id, "capture.yaml")}
}

func terminalFragmentStore(t *testing.T, dir, id string, identity fragmentRelayIdentity) processor.PacketCustodyConfig {
	t.Helper()
	store := packetreceipt.StoreConfig{Directory: filepath.Join(dir, "custody"), DestinationID: id, Protection: "private",
		MaxBytes: 1 << 20, MaxRecordBytes: 64 << 10, MaxSessions: 4, MaxRecords: 8, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	return processor.PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: id, SigningCertificate: identity.cert, SigningKey: identity.key}
}

func TestHuntVoIPReliableFragmentRelayPreservesCentralCustody(t *testing.T) {
	const hunterID, centralID = "fragment-edge", "fragment-central"
	const passes = 2
	for _, relayIDs := range [][]string{{"relay-near"}, {"relay-near", "relay-far"}} {
		t.Run(fmt.Sprintf("%d relays", len(relayIDs)), func(t *testing.T) {
			dir := t.TempDir()
			trust, ids := fragmentRelayTrust(t, append([]string{hunterID, centralID}, relayIDs...)...)
			input := filepath.Join(dir, "input.pcap")
			physical := writeRelayFragmentReplay(t, input, relayReplayGroups(t))
			output := filepath.Join(dir, "central-output.pcap")
			spoolConfig := initializeCentralFragmentOrigin(t, dir, hunterID, centralID, ids[centralID].cert)
			cfg := fragmentRelayNodeConfig(dir, trust, centralID, ids[centralID])
			cfg.RelayOrigins = map[string][]string{relayIDs[0]: {hunterID}}
			cfg.WriteFile = output
			cfg.PcapWriterConfig = processor.DefaultPcapWriterConfig()
			cfg.PcapWriterConfig.Enabled = true
			cfg.PcapWriterConfig.OutputDir = filepath.Join(dir, "calls")
			cfg.PacketCustody = terminalFragmentStore(t, dir, centralID, ids[centralID])
			central, err := processor.New(cfg)
			require.NoError(t, err)
			joinCentral := startVoIPReplayProcessor(t, central)
			upstream := central.ListenAddr()
			type runningRelay struct {
				node *processor.Processor
				join func()
			}
			var relays []runningRelay
			for i, id := range relayIDs {
				config := fragmentRelayNodeConfig(dir, trust, id, ids[id])
				config.UpstreamAddr = upstream
				var filters []*management.Filter
				if i+1 < len(relayIDs) {
					config.RelayOrigins = map[string][]string{relayIDs[i+1]: {hunterID}}
				} else {
					for _, user := range []string{"relay4", "relay6", "relay-vx"} {
						filters = append(filters, &management.Filter{Id: user, Pattern: user, Type: management.FilterType_FILTER_SIP_USER, Enabled: true})
					}
				}
				p, err := processor.New(config)
				require.NoError(t, err)
				join := startVoIPReplayProcessor(t, p, filters...)
				relays = append(relays, runningRelay{p, join})
				upstream = p.ListenAddr()
			}
			runVoIPFileReplay(t, hunterID, upstream, input, ids[hunterID].cert, ids[hunterID].key, passes,
				"--tls-ca="+trust, "--packet-delivery-profile=reliable", "--packet-ack-scope=central", "--preserve-fragment-originals", "--sip-port=", "--rtp-port-range=")

			status, err := central.GetHunterStatus(t.Context(), &management.StatusRequest{})
			require.NoError(t, err)
			stats := status.GetProcessorStats()
			require.Equal(t, centralID, stats.GetRawPackets().GetDestinationId())
			require.EqualValues(t, passes*len(physical)/2, stats.GetRawPackets().GetReceiver().GetCheckpointedPacketProducts())
			require.Zero(t, stats.GetRawPackets().GetReceiver().GetDuplicatePacketProducts())
			for _, relay := range relays {
				status, err := relay.node.GetHunterStatus(t.Context(), &management.StatusRequest{})
				require.NoError(t, err)
				require.Nil(t, status.GetProcessorStats().GetRawPackets().GetReceiver())
				require.Zero(t, relay.node.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			}
			report := stats.GetPacketBatchReports().GetReports()
			require.Len(t, report, 1)
			require.Equal(t, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, report[0].GetIngress())
			require.Equal(t, relayIDs[0], report[0].GetPeerId())
			require.Equal(t, hunterID, report[0].GetSourceId())
			require.NotNil(t, report[0].Duplicate)
			require.False(t, report[0].GetDuplicate())

			spool, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			require.Equal(t, packetwire.FragmentOriginalsVersion, spool.FragmentOriginalsVersion())
			origin := spool.Status()
			require.Equal(t, packetspool.Central, origin.Identity.AckScope)
			require.Equal(t, centralID, origin.Identity.DestinationID)
			require.EqualValues(t, 1, origin.AckedSequence, "only the central's pinned signing key can acknowledge the batch")
			require.True(t, origin.RetirementConfirmed)
			require.Zero(t, origin.PendingRecords)

			for i := len(relays) - 1; i >= 0; i-- {
				relays[i].join()
			}
			joinCentral()
			store, err := packetreceipt.Open(cfg.PacketCustody.Store)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			require.Equal(t, passes, store.Stats().Sessions)
			require.Equal(t, passes, store.Stats().HistoryRecords)
			require.Zero(t, store.Stats().PendingRecords)

			var expected []relayFragmentFrame
			for range passes {
				expected = append(expected, physical...)
			}
			require.Equal(t, expected, readRelayFragmentReplay(t, output))
			calls, err := filepath.Glob(filepath.Join(cfg.PcapWriterConfig.OutputDir, "*.pcap"))
			require.NoError(t, err)
			var byCall []relayFragmentFrame
			for _, call := range calls {
				frames := readRelayFragmentReplay(t, call)
				require.Zero(t, len(frames)%2, "physical group was split in %s", call)
				byCall = append(byCall, frames...)
			}
			require.ElementsMatch(t, expected, byCall)
		})
	}
}

type relayRefusalOutput struct {
	log     bytes.Buffer
	refused chan struct{}
}

func (w *relayRefusalOutput) Write(p []byte) (int, error) {
	n, err := w.log.Write(p)
	if w.refused != nil && bytes.Contains(w.log.Bytes(), []byte("reliable raw relay origin delegation rejected")) {
		close(w.refused)
		w.refused = nil
	}
	return n, err
}

func TestHuntVoIPReliableFragmentRelayDenialKeepsPendingSpool(t *testing.T) {
	const hunterID, relayID, centralID = "fragment-edge", "fragment-relay", "fragment-central"
	dir := t.TempDir()
	trust, ids := fragmentRelayTrust(t, hunterID, relayID, centralID)
	input := filepath.Join(dir, "retained.pcap")
	physical := eventfixture.SIPFragmentFrames(t, false, 45, "retained")
	writeRelayFragmentReplay(t, input, physical[:])
	spoolConfig := initializeCentralFragmentOrigin(t, dir, hunterID, centralID, ids[centralID].cert)
	assigned := seedReliableFragmentReplay(t, spoolConfig, input)
	digest, err := packetreceipt.BatchDigest(assigned)
	require.NoError(t, err)

	cfg := fragmentRelayNodeConfig(dir, trust, centralID, ids[centralID])
	cfg.PacketCustody = terminalFragmentStore(t, dir, centralID, ids[centralID])
	// The verified relay is allowed to forward a different source. Its TLS
	// identity cannot grant authority for the hunter that owns this spool.
	cfg.RelayOrigins = map[string][]string{relayID: {"authorized-source"}}
	central, err := processor.New(cfg)
	require.NoError(t, err)
	joinCentral := startVoIPReplayProcessor(t, central)
	relayConfig := fragmentRelayNodeConfig(dir, trust, relayID, ids[relayID])
	relayConfig.UpstreamAddr = central.ListenAddr()
	relay, err := processor.New(relayConfig)
	require.NoError(t, err)
	joinRelay := startVoIPReplayProcessor(t, relay)

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	hunter := ids[hunterID]
	child := voipFileReplayCommand(ctx, hunterID, relay.ListenAddr(), input, hunter.cert, hunter.key, 1,
		"--tls-ca="+trust, "--packet-delivery-profile=reliable", "--packet-ack-scope=central", "--preserve-fragment-originals",
		"--sip-port=", "--rtp-port-range=", "--shutdown-drain-timeout-ms=200", "--shutdown-timeout-ms=2000")
	refused, done := make(chan struct{}), make(chan struct{})
	output := &relayRefusalOutput{refused: refused}
	child.Stdout, child.Stderr = output, output
	require.NoError(t, child.Start())
	var childErr error
	go func() {
		defer close(done)
		childErr = child.Wait()
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-refused:
	case <-done:
		t.Fatalf("hunter exited before central refused its delegated stream: %s", output.log.String())
	case <-ctx.Done():
		<-done
		t.Fatalf("central delegation refusal was not observed: %s", output.log.String())
	}
	if err := child.Process.Signal(os.Interrupt); err != nil {
		require.ErrorIs(t, err, os.ErrProcessDone)
	}
	<-done
	require.NoError(t, ctx.Err())
	require.Error(t, childErr)

	status, err := central.GetHunterStatus(t.Context(), &management.StatusRequest{})
	require.NoError(t, err)
	require.Zero(t, status.GetProcessorStats().GetRawPackets().GetReceiver().GetCheckpointedPacketProducts())
	require.Empty(t, status.GetProcessorStats().GetPacketBatchReports().GetReports())
	joinRelay()
	joinCentral()
	store, err := packetreceipt.Open(cfg.PacketCustody.Store)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.Zero(t, store.FragmentOriginalsVersion())
	require.Zero(t, store.Stats().HistoryRecords)
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.Zero(t, spool.Status().AckedSequence)
	retained, err := spool.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 1)
	require.Equal(t, assigned.Sequence, retained[0].Sequence)
	require.Len(t, retained[0].Packets[0].GetOfflineFragmentOriginals().GetRecords(), 2)
	actual, err := packetreceipt.BatchDigest(retained[0])
	require.NoError(t, err)
	require.Equal(t, digest, actual)
}
