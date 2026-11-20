//go:build cli || all

package rm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func administrationCertificate(t *testing.T) (string, eventdest.Binding) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "receiver.crt")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	key, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	binding, err := eventdest.LoadBinding("receiver", path)
	require.NoError(t, err)
	return path, binding
}

func TestPacketSpoolPurgeCommandRetainsExactCustodyMetadata(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "encrypted"}[encrypted], func(t *testing.T) {
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "receiver", AckScope: "central", Protection: "private"}
			args := []string{"--dir", config.Directory, "--source-id", "edge", "--destination-id", "receiver", "--ack-scope", "central"}
			if encrypted {
				config.Protection = "encrypted"
				key := filepath.Join(t.TempDir(), "key")
				require.NoError(t, os.WriteFile(key, bytes.Repeat([]byte{0x42}, 32), 0600))
				var err error
				config.Keys, err = securestore.LoadKeyring(securestore.KeyConfig{Active: securestore.KeyRef{ID: "key", File: key}})
				require.NoError(t, err)
				args = append(args, "--key-id", "key", "--key-file", key)
			}
			args = append(args, "--protection", config.Protection)
			require.NoError(t, packetspool.Initialize(config))
			s, err := packetspool.Open(config)
			require.NoError(t, err)
			_, err = s.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("original")}}})
			require.NoError(t, err)
			before := s.Status()
			command := newPacketSpoolPurgeCommand()
			command.SetArgs(args)
			command.SetOut(&bytes.Buffer{})
			require.Error(t, command.Execute(), "live store must exclude offline administration")
			afterRefusal := s.Status()
			afterRefusal.OldestAge = before.OldestAge // Elapsed age is observational, not custody.
			require.Equal(t, before, afterRefusal)
			require.NoError(t, s.Close())
			command = newPacketSpoolPurgeCommand()
			command.SetOut(&bytes.Buffer{})
			command.SetArgs(args)
			require.NoError(t, command.Execute())
			s, err = packetspool.Open(config)
			require.NoError(t, err)
			defer func() { require.NoError(t, s.Close()) }()
			after := s.Status()
			require.Equal(t, before.Identity, after.Identity)
			require.Equal(t, before.LastSequence, after.LastSequence)
			require.Zero(t, after.AckedSequence)
			require.Zero(t, after.PendingRecords)
			require.Equal(t, destinationaccess.Blocked, after.DestinationAccess.Mode)
			loss, err := s.PendingLosses()
			require.NoError(t, err)
			require.Equal(t, []packetspool.LossRange{{First: 1, Last: 1, Reason: "purged"}}, loss.Ranges)
		})
	}
}

func TestEventSpoolPurgeCommandChecksSourceBeforeRecoveryAndRetainsLoss(t *testing.T) {
	certificate, binding := administrationCertificate(t)
	config := eventspool.Config{Directory: filepath.Join(t.TempDir(), "events"), DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint}
	spool, err := eventspool.Open(config)
	require.NoError(t, err)
	policy := eventspool.SessionPolicy{Version: 2, SourceNodeID: "edge", ProducerSessionID: "session", DeliveryProfile: "reliable", SemanticRevision: 1, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint}
	require.NoError(t, spool.BindSessionPolicy(policy))
	env := events.Envelope{Timestamp: time.Unix(1, 0).UTC(), EventID: events.DeliveryEventID("edge", "session", 1), ProducerSessionID: "session", EventSequence: 1, UID: "uid", NodeID: "edge", Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2")}, CaptureScope: events.CaptureScopeFiltered, Provenance: events.SourceProvenance{CaptureSource: "test"}}
	batch, err := protoadapter.ToProtoBatch("edge", "session", 1, []events.Event{events.NewDNSEvent(env)}, nil, 1)
	require.NoError(t, err)
	_, err = spool.Enqueue(batch)
	require.NoError(t, err)
	before := spool.CompletionSnapshot()
	require.NoError(t, spool.Close())
	orphan := filepath.Join(config.Directory, ".manifest-preserve")
	require.NoError(t, os.WriteFile(orphan, []byte("evidence"), 0600))
	args := []string{"--dir", config.Directory, "--destination-id", "receiver", "--trusted-cert", certificate}
	command := newEventSpoolPurgeCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetArgs(append(append([]string(nil), args...), "--source-id", "other"))
	require.ErrorContains(t, command.Execute(), "source identity differs")
	require.FileExists(t, orphan, "source refusal must precede recovery cleanup")
	command = newEventSpoolPurgeCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetArgs(append(args, "--source-id", "edge"))
	require.NoError(t, command.Execute())
	spool, err = eventspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	actual, present := spool.SessionPolicy()
	require.True(t, present)
	require.Equal(t, policy, actual)
	after := spool.CompletionSnapshot()
	require.Equal(t, before.LastEventSequence, after.LastEventSequence)
	require.Equal(t, before.LastBatchSequence, after.LastBatchSequence)
	require.Zero(t, after.Status.PendingRecords)
	require.Positive(t, after.Status.PendingLosses)
	require.Equal(t, destinationaccess.Blocked, after.Status.DestinationAccess.Mode)
}

func TestEventRootPurgeCommandAndDirectChildExclusion(t *testing.T) {
	certificate, binding := administrationCertificate(t)
	root := filepath.Join(t.TempDir(), "upstream")
	manager := upstream.NewManager(upstream.Config{ForwardMode: "events", EventDestination: binding, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: certificate + ".key"}, nil)
	defer manager.Disconnect()
	router, err := upstream.NewEventRouter(manager, upstream.EventRouterConfig{SpoolDirectory: root, Destination: binding})
	require.NoError(t, err)
	require.NoError(t, router.Close(context.Background()))
	command := newEventSpoolPurgeCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetArgs([]string{"--dir", root, "--upstream-root", "--destination-id", "receiver", "--trusted-cert", certificate})
	require.NoError(t, command.Execute())
	router, err = upstream.NewEventRouter(manager, upstream.EventRouterConfig{SpoolDirectory: root, Destination: binding})
	require.NoError(t, err)
	require.Equal(t, destinationaccess.Blocked, router.DestinationAccessStatus().DestinationAccess.Mode)
	require.NoError(t, router.Close(context.Background()))
	child := filepath.Join(root, "node", "session")
	require.ErrorContains(t, refuseUpstreamEventChild(child), "--upstream-root")
	// Even incomplete or malicious authority evidence cannot permit bypass.
	broken := t.TempDir()
	require.NoError(t, os.Symlink("missing", filepath.Join(broken, "destination-access.json")))
	require.ErrorContains(t, refuseUpstreamEventChild(filepath.Join(broken, "node", "session")), "--upstream-root")
}

func TestSpoolPurgeCommandRejectsInvalidFlagsAndMissingStoresBeforeEffects(t *testing.T) {
	for _, value := range []string{"-1", "+1", "0x10", " 1", "18446744073709551616"} {
		command := newPacketSpoolPurgeCommand()
		command.SetOut(&bytes.Buffer{})
		command.SetArgs([]string{"--max-records", value})
		require.ErrorContains(t, command.Execute(), "max-records")
	}
	root := filepath.Join(t.TempDir(), "missing")
	command := newPacketSpoolPurgeCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetArgs([]string{"--dir", root, "--source-id", "edge", "--destination-id", "receiver", "--protection", "private"})
	require.Error(t, command.Execute())
	require.NoDirExists(t, root)
	command = newPacketSpoolPurgeCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetContext(func() context.Context { ctx, cancel := context.WithCancel(context.Background()); cancel(); return ctx }())
	command.SetArgs([]string{"--dir", root, "--source-id", "edge", "--destination-id", "receiver", "--protection", "private"})
	require.ErrorIs(t, command.Execute(), context.Canceled)
	require.NoDirExists(t, root)
}
