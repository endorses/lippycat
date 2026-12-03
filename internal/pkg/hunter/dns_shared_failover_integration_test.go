//go:build all

package hunter

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestDNSPacketHunterSharedPolicyStickyFailover(t *testing.T) {
	pair, cert, key, roots := rawIntegrationCertificate(t)
	policy, signer := policyfixture.Config(t)
	policy.SigningKeyFile = ""
	// Each replica starts with an independently persisted snapshot signed by the same authority.
	startReplica := func(id, domain string, revision uint64) *failoverProcessorRuntime {
		t.Helper()
		cfg := policy
		cfg.StateFile = filepath.Join(t.TempDir(), "policy", "snapshot.pb")
		cfg.Startup = "cached"
		state, err := filterpolicy.Open(cfg)
		require.NoError(t, err)
		rule := dnsNativeRule(cfg.Namespace()+"domain", domain)
		rule.Revision = revision
		signed, err := state.Verifier().Sign(signer, revision, []*management.Filter{rule})
		require.NoError(t, err)
		require.NoError(t, state.Accept(signed, nil))
		require.NoError(t, state.Close())
		return startFailoverProcessor(t, processor.Config{
			ProcessorID: id, ListenAddr: "127.0.0.1:0", FilterPolicy: cfg,
			FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), WriteFile: filepath.Join(t.TempDir(), "packets.pcap"),
			TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
		}, pair, roots, events.KindDNS)
	}
	primary := startReplica("primary", "first.test", 1)
	backup := startReplica("backup", "second.test", 2)
	h, err := New(Config{
		HunterID: "edge", CaptureInterfaces: emptyPathCaptureInterfaces(t), FilterPolicy: policy,
		Processors: []failover.Endpoint{{Address: primary.address}, {Address: backup.address}},
		Failover:   failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond},
		BufferSize: 32, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, ForwardMode: "packets", NoFilterPolicy: "deny",
		SupportedFilterTypes: protocolcatalog.MustLookup("dns").SupportedFilterTypes,
		TLSEnabled:           true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	native, err := dnscapture.NewPacketProcessor(ctx, h, dnscapture.PacketProcessorConfig{Ports: []uint16{53}, MaxSessions: 4, MaxBytes: 64 << 20, MaxAge: time.Minute})
	require.NoError(t, err)
	h.SetPacketProcessor(native)
	require.NoError(t, h.captureManager.PrepareBuffer())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("DNS hunter failed to stop")
		}
		native.Close()
		require.NoError(t, h.Close())
	})
	t.Cleanup(stop)
	waitReady := func(receiver *failoverProcessorRuntime, revision, count uint64) {
		t.Helper()
		require.Eventually(t, func() bool {
			selection := h.statsCollector.ToProto(uint32(h.filterManager.GetFilterCount())).GetProcessorSelection()
			return selection.GetState() == "connected" && selection.GetActiveEndpoint() == receiver.address &&
				selection.GetFailoverCount() == count && h.filterManager.PolicyRevision() == revision &&
				h.captureManager.ActiveCaptureEpoch() != ""
		}, 10*time.Second, 5*time.Millisecond, "waiting for the selected processor, policy revision, and capture epoch")
	}
	var transactionID uint16
	send := func(domain string) []byte {
		t.Helper()
		wire := sharedDNSSelectionWire(t, domain)
		transactionID++
		binary.BigEndian.PutUint16(wire, transactionID)
		packet := dnsSelectionPacket(t, wire, false)
		packet.Metadata().Timestamp = time.Now()
		info := eventFixtureInActiveCapture(t, h, capture.PacketInfo{Packet: packet, Interface: "fixture0", LinkType: layers.LinkTypeEthernet})
		require.True(t, h.captureManager.GetPacketBuffer().Send(info))
		return packet.Data()
	}
	waitPackets := func(receiver *failoverProcessorRuntime, count uint64) {
		t.Helper()
		require.Eventually(t, func() bool { return receiver.p.GetStats().TotalPacketsReceived == count }, 10*time.Second, 5*time.Millisecond)
	}
	waitReady(primary, 1, 0)
	send("second.test")
	first := send("first.test")
	waitPackets(primary, 1)
	primary.stop()
	assertFailoverPCAP(t, primary.config.WriteFile, [][]byte{first})
	waitReady(backup, 2, 1)
	send("first.test")
	second := send("second.test")
	waitPackets(backup, 1)
	recoveredCfg := primary.config
	recoveredCfg.ListenAddr = primary.address
	recoveredCfg.WriteFile = filepath.Join(t.TempDir(), "recovered.pcap")
	recovered := startFailoverProcessor(t, recoveredCfg, pair, roots, events.KindDNS)
	third := send("second.test")
	waitPackets(backup, 2)
	waitReady(backup, 2, 1)
	require.Zero(t, recovered.p.GetStats().TotalPacketsReceived)
	stop()
	require.EqualValues(t, 5, native.Stats().ProcessedPackets)
	backup.stop()
	assertFailoverPCAP(t, backup.config.WriteFile, [][]byte{second, third})
}
