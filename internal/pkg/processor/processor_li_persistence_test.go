//go:build (processor || tap || all) && li && linux

package processor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/li/x1/schema"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// This fixture uses the actual Processor startup, encrypted owners, ADMF XML,
// packet encoder, reorder callbacks, journal and restart approval path.
type persistentProcessorFixture struct {
	config                  Config
	xid, did                uuid.UUID
	mdfListener             net.Listener
	mu                      sync.Mutex
	target                  string
	port                    int
	includeTask             bool
	endTime                 time.Time
	partialSnapshot         bool
	extraDID                uuid.UUID
	extraTarget             string
	includeExtraScope       bool
	explicitDeactivation    bool
	taskDeliveryType        string
	destinationDeliveryType string
}

func TestProcessorX3ReplayPolicyWiring(t *testing.T) {
	for _, policy := range []string{"", "hold", "purge"} {
		p := &Processor{config: Config{LIDeliveryX3SpoolReplayPolicy: policy}}
		require.Equal(t, policy, p.liDeliveryConfig().X3SpoolReplayPolicy)
		err := validateIndependentStorageKeys(p.config, nil)
		if policy == "purge" {
			require.Error(t, err, "an explicit persistent operation requires LI")
		} else {
			require.NoError(t, err, "default hold without a spool preserves disabled-LI compatibility")
		}
	}
}

func TestProcessorPersistentRTPObservationIdentity(t *testing.T) {
	p := &Processor{liStorage: &liStoragePreparation{captureEpoch: uuid.New()}}
	packet := dirRTPPacket(42, "::ffff:192.0.2.1", "1000", "192.0.2.2", "2000")
	packet.NodeID, packet.Interface, packet.Transport = "sensor", "capture-source", 17
	first, err := p.newRTPProvenance(packet)
	require.NoError(t, err)
	second, err := p.newRTPProvenance(packet)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", first.SourceAddress)
	require.Equal(t, "non_call", first.Kind)
	require.Equal(t, "rtp", first.SourceKind)
	require.Equal(t, first.CaptureEpoch, second.CaptureEpoch)
	require.EqualValues(t, 1, first.ObservationSequence)
	require.EqualValues(t, 2, second.ObservationSequence)
	p.liStorage.observationSequence.Store(^uint64(0))
	_, err = p.newRTPProvenance(packet)
	require.Error(t, err, "an exhausted capture sequence cannot wrap or invent another epoch")
	p.liStorage.observationSequence.Store(0)
	packet.Interface = ""
	_, err = p.newRTPProvenance(packet)
	require.Error(t, err, "non-call capture never invents a source identity")
	require.Zero(t, p.liStorage.observationSequence.Load())
}

func newPersistentProcessorFixture(t *testing.T) *persistentProcessorFixture {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	// Reserve the endpoint throughout capture and restart. Without accepting
	// connections, the fixture cannot complete TLS or receive any products.
	f := &persistentProcessorFixture{mdfListener: listener, xid: uuid.New(), did: uuid.New(), port: port, target: "sip:alice@example.invalid", includeTask: true}
	t.Cleanup(func() {
		if f.mdfListener != nil {
			require.NoError(t, f.mdfListener.Close())
		}
	})
	f.config = storageKeyStartupConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestBody, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read ADMF request: %v", readErr)
			return
		}
		if !bytes.Contains(requestBody, []byte("GetAllDetailsRequest")) {
			if _, err := w.Write(processorConflictAcknowledgment(t, requestBody)); err != nil {
				t.Logf("ADMF acknowledgment: %v", err)
			}
			return
		}
		f.mu.Lock()
		taskDelivery, destinationDelivery := f.taskDeliveryType, f.destinationDeliveryType
		if taskDelivery == "" {
			taskDelivery = "X3Only"
		}
		if destinationDelivery == "" {
			destinationDelivery = "X3Only"
		}
		xid, did, target, ip := schema.UUID(f.xid.String()), schema.UUID(f.did.String()), schema.SIPURI(f.target), "127.0.0.1"
		implicit := true
		if f.explicitDeactivation {
			implicit = false
		}
		response := schema.GetAllDetailsResponse{
			NeStatusDetails:                    &schema.NeStatusDetails{NeStatus: "operational"},
			ListOfGenericObjectResponseDetails: &schema.ListOfGenericObjectResponseDetails{},
			ListOfTaskResponseDetails:          &schema.ListOfTaskResponseDetails{},
			ListOfDestinationResponseDetails: &schema.ListOfDestinationResponseDetails{DestinationResponseDetails: []*schema.DestinationResponseDetails{{DestinationDetails: &schema.DestinationDetails{
				DId: &did, DeliveryType: destinationDelivery, DeliveryAddress: &schema.DeliveryAddress{IpAddressAndPort: &schema.IPAddressPort{Address: &schema.IPAddress{IPv4Address: &ip}, Port: &schema.Port{TCPPort: &f.port}}},
			}}}},
		}
		if f.extraDID != uuid.Nil {
			extraDID := schema.UUID(f.extraDID.String())
			response.ListOfDestinationResponseDetails.DestinationResponseDetails = append(response.ListOfDestinationResponseDetails.DestinationResponseDetails, &schema.DestinationResponseDetails{DestinationDetails: &schema.DestinationDetails{
				DId: &extraDID, DeliveryType: destinationDelivery, DeliveryAddress: &schema.DeliveryAddress{IpAddressAndPort: &schema.IPAddressPort{Address: &schema.IPAddress{IPv4Address: &ip}, Port: &schema.Port{TCPPort: &f.port}}},
			}})
		}
		if f.includeTask {
			var end *schema.QualifiedMicrosecondDateTime
			start := schema.QualifiedMicrosecondDateTime("2020-01-02T03:04:05.000000Z")
			var mediation *schema.ListOfMediationDetails
			if !f.endTime.IsZero() {
				value := schema.QualifiedMicrosecondDateTime(f.endTime.Format(time.RFC3339Nano))
				end = &value
			}
			if !f.partialSnapshot {
				mediationType := map[string]string{"X3Only": "HI3Only", "X2Only": "HI2Only", "X2andX3": "HI2andHI3"}[taskDelivery]
				mediation = &schema.ListOfMediationDetails{MediationDetails: []*schema.MediationDetails{{DeliveryType: mediationType, StartTime: &start, EndTime: end}}}
			}
			response.ListOfTaskResponseDetails.TaskResponseDetails = []*schema.TaskResponseDetails{{TaskDetails: &schema.TaskDetails{
				XId: &xid, DeliveryType: taskDelivery, ImplicitDeactivationAllowed: &implicit, ListOfMediationDetails: mediation,
				TargetIdentifiers: &schema.ListOfTargetIdentifiers{TargetIdentifier: []*schema.TargetIdentifier{{SipUri: &target}}}, ListOfDIDs: &schema.ListOfDids{DId: []*schema.UUID{&did}},
			}, TaskStatus: &schema.TaskStatus{ProvisioningStatus: "active"}}}
		}
		if f.includeTask && f.includeExtraScope {
			details := response.ListOfTaskResponseDetails.TaskResponseDetails[0].TaskDetails
			extraDID, extraTarget := schema.UUID(f.extraDID.String()), schema.SIPURI(f.extraTarget)
			details.ListOfDIDs.DId = append(details.ListOfDIDs.DId, &extraDID)
			details.TargetIdentifiers.TargetIdentifier = append(details.TargetIdentifiers.TargetIdentifier, &schema.TargetIdentifier{SipUri: &extraTarget})
		}
		body, err := xml.Marshal(response)
		f.mu.Unlock()
		if err != nil {
			t.Errorf("marshal ADMF response: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		if _, err := w.Write(body); err != nil {
			t.Logf("ADMF response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	f.config.ProcessorID = "persistent-processor-test"
	f.config.LIADMFEndpoint, f.config.LIADMFSyncOnStartup, f.config.LIADMFSyncTimeout = server.URL, true, 3*time.Second
	f.config.LIDeliveryX3SpoolDir = filepath.Join(t.TempDir(), "x3")
	f.config.LIDeliveryX3SpoolMaxBytes = 384 << 20
	// Persistent X3 also upgrades the shared control/sequence owner to the
	// bounded segmented workspace; keep both independent journals provisioned.
	f.config.LIDeliveryX2SpoolMaxBytes = 384 << 20
	key := storageKeyRef(t, "x3-active", 7)
	f.config.LIDeliveryX3SpoolKeyFile, f.config.LIDeliveryX3SpoolKeyID = key.File, key.ID
	f.config.LIDeliveryX3MaxAge = time.Minute
	f.config.LIDeliveryX3SpoolReplayPolicy = "hold"
	f.config.LIDeliveryShutdownTimeout = time.Millisecond
	return f
}

func (f *persistentProcessorFixture) open(t *testing.T) *Processor {
	t.Helper()
	p, err := New(f.config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
	p.ctx, p.cancel = context.WithCancel(context.Background())
	return p
}

func (f *persistentProcessorFixture) captureAndClose(t *testing.T, p *Processor) uuid.UUID {
	t.Helper()
	require.NoError(t, p.startLIManager())
	task, err := p.liManager.GetTaskDetails(f.xid)
	require.NoError(t, err)
	require.Equal(t, li.TaskStatusActive, task.Status)
	for _, sequence := range []uint16{1, 3} {
		packet := dirRTPPacket(42, dirUEAddr, dirUEPort, dirCoreAddr, dirCorePort)
		packet.Timestamp = time.Now().UTC()
		packet.VoIPData.SequenceNum = sequence
		packet.RawData[0], packet.RawData[1] = byte(sequence), 0x55
		// SIP identity filters reach RTP through the authoritative call match,
		// never as a fabricated packet-level direct IP match.
		p.processLIPacketWithProvenance(packet, nil, []string{"li-" + f.xid.String() + "-0"})
	}
	result := p.callLifecycle.Finalize(dirCallID, CallFinalizationProtocolComplete)
	require.True(t, result.Finalized)
	require.NoError(t, result.Err, "normal completion must drain accepted reorder work before durable call closure")
	require.NoError(t, liDeliveryClient.FlushPersistence(context.Background()))
	require.Equal(t, 2, liDeliveryClient.X3JournalStats().Persisted)
	require.True(t, p.callLifecycle.IsFinalized(dirCallID))
	return p.liManager.StateIncarnation()
}

func exportProcessorX3Approval(t *testing.T) (string, delivery.X3ReplayManifest) {
	t.Helper()
	path := newTestFilterFile(t)
	require.NoError(t, liDeliveryClient.ExportHeldX3JournalManifest(path))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var manifest delivery.X3ReplayManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	return path, manifest
}

func (f *persistentProcessorFixture) listenMDF(t *testing.T) <-chan *x2x3.PDU {
	t.Helper()
	listener := f.mdfListener
	require.NotNil(t, listener)
	f.mdfListener = nil
	return serveTestMDF(t, listener)
}

func serveTestMDF(t *testing.T, tcpListener net.Listener) <-chan *x2x3.PDU {
	t.Helper()
	products := make(chan *x2x3.PDU, 8)
	var mu sync.Mutex
	var workers sync.WaitGroup
	connections := make(map[net.Conn]struct{})
	closed := false
	t.Cleanup(func() {
		mu.Lock()
		closed = true
		for connection := range connections {
			_ = connection.Close()
		}
		mu.Unlock()
		require.NoError(t, tcpListener.Close())
		workers.Wait()
	})
	certDir := filepath.Join("..", "..", "..", "test", "testcerts", "li")
	certificate, err := tls.LoadX509KeyPair(filepath.Join(certDir, "mdf-server-cert.pem"), filepath.Join(certDir, "mdf-server-key.pem"))
	require.NoError(t, err)
	caBytes, err := os.ReadFile(filepath.Join(certDir, "ca-cert.pem"))
	require.NoError(t, err)
	ca := x509.NewCertPool()
	require.True(t, ca.AppendCertsFromPEM(caBytes))
	listener := tls.NewListener(tcpListener, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca})
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = connection.Close()
				return
			}
			connections[connection] = struct{}{}
			workers.Add(1)
			mu.Unlock()
			// Destination health and X3 transport use distinct connections. Read
			// every accepted stream instead of waiting on the health connection.
			go func() {
				defer workers.Done()
				defer func() { _ = connection.Close(); mu.Lock(); delete(connections, connection); mu.Unlock() }()
				_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
				for {
					pdu, err := x2x3.ReadPDU(connection)
					if err != nil {
						return
					}
					products <- pdu
				}
			}()
		}
	}()
	return products
}

func TestProcessorPersistentX3NormalCloseRestartApprovalMDF(t *testing.T) {
	f := newPersistentProcessorFixture(t)
	p := f.open(t)
	incarnation := f.captureAndClose(t, p)
	require.NoError(t, p.Shutdown())
	journal, err := delivery.OpenJournal(delivery.JournalConfig{Interface: delivery.PDUTypeX3,
		Dir: f.config.LIDeliveryX3SpoolDir, KeyFile: f.config.LIDeliveryX3SpoolKeyFile, KeyID: f.config.LIDeliveryX3SpoolKeyID,
		MaxBytes: f.config.LIDeliveryX3SpoolMaxBytes, MaxPending: 10000, MaxRecords: 2_000_000,
		StateIncarnation: incarnation, MaxAge: f.config.LIDeliveryX3MaxAge, PreserveSequences: true})
	require.NoError(t, err)
	var original [][]byte
	require.NoError(t, journal.VisitHeld(func(record delivery.JournalRecord) error {
		original = append(original, append([]byte(nil), record.Data...))
		return nil
	}))
	require.NoError(t, journal.Close())
	require.Len(t, original, 2)
	restarted := f.open(t)
	require.Equal(t, 2, liDeliveryClient.X3JournalStats().Held)
	require.Zero(t, liDeliveryClient.QueueDepth(), "recovery alone never authorizes transport")
	path, manifest := exportProcessorX3Approval(t)
	require.Len(t, manifest.Records, 2)
	for _, record := range manifest.Records {
		require.Equal(t, incarnation, record.StateIncarnation)
		require.Equal(t, dirCallID, record.Provenance.CallID)
		require.NotEqual(t, uuid.Nil, record.Provenance.CallIncarnation)
	}
	require.Equal(t, manifest.Records[0].Provenance.CallIncarnation, manifest.Records[1].Provenance.CallIncarnation)
	products := f.listenMDF(t)
	restarted.config.LIDeliveryX3SpoolReplayManifest = path
	require.NoError(t, restarted.startLIManager())
	require.Equal(t, incarnation, restarted.liManager.StateIncarnation())
	for index := range 2 {
		select {
		case product := <-products:
			require.Equal(t, x2x3.PDUTypeX3, product.Header.Type)
			require.Equal(t, f.xid, product.Header.XID)
			encoded, err := product.MarshalBinary()
			require.NoError(t, err)
			require.Equal(t, original[index], encoded, "MDF receives the original accepted encoded bytes after restart")
		case <-time.After(5 * time.Second):
			t.Fatalf("approved historical product did not reach TLS MDF: journal=%+v client=%+v", liDeliveryClient.X3JournalStats(), liDeliveryClient.Stats())
		}
	}
	// Reused protocol Call-ID after restart gets a fresh incarnation while the
	// durable X3 sequence context continues above both replayed products.
	packet := dirRTPPacket(42, dirUEAddr, dirUEPort, dirCoreAddr, dirCorePort)
	packet.Timestamp, packet.VoIPData.SequenceNum = time.Now().UTC(), 5
	restarted.processLIPacketWithProvenance(packet, nil, []string{"li-" + f.xid.String() + "-0"})
	grant, err := restarted.callLifecycle.Admit(dirCallID)
	require.NoError(t, err)
	require.NotEqual(t, manifest.Records[0].Provenance.CallIncarnation, grant.Incarnation())
	grant.Release()
	select {
	case product := <-products:
		encoded, err := product.MarshalBinary()
		require.NoError(t, err)
		checkpoint, err := x2x3.ProductSequenceCheckpoint(encoded)
		require.NoError(t, err)
		require.EqualValues(t, 3, checkpoint.Next, "restored sequence emits 2 after historical 0 and 1")
	case <-time.After(5 * time.Second):
		t.Fatal("fresh call incarnation did not reach the MDF after historical replay")
	}
	require.NoError(t, restarted.Shutdown())
}

func TestProcessorPersistentX3ReplayRequiresCurrentAuthority(t *testing.T) {
	for _, scenario := range []string{"no_approval", "task_changed", "destination_changed", "withdrawal", "expired", "state_changed"} {
		t.Run(scenario, func(t *testing.T) {
			f := newPersistentProcessorFixture(t)
			if scenario == "expired" {
				f.config.LIDeliveryX3MaxAge = 200 * time.Millisecond
			}
			p := f.open(t)
			f.captureAndClose(t, p)
			if scenario == "withdrawal" {
				require.NoError(t, p.liManager.DeactivateTask(f.xid))
				f.mu.Lock()
				f.includeTask = false
				f.mu.Unlock()
			}
			require.NoError(t, p.Shutdown())
			if scenario == "state_changed" {
				f.config.LIStateFile = newTestFilterFile(t)
				_, err := li.InitializeEncryptedStateStore(f.config.LIStateFile, f.config.LIStateKeys, li.StateOfflineOptions{})
				require.NoError(t, err)
				other, err := New(f.config)
				require.Error(t, err, "an unrelated authenticated state incarnation cannot adopt retained X3")
				require.Nil(t, other)
				return
			}
			if scenario == "expired" {
				time.Sleep(220 * time.Millisecond)
			}
			restarted := f.open(t)
			path, manifest := exportProcessorX3Approval(t)
			if scenario == "withdrawal" {
				require.Empty(t, manifest.Records)
			} else {
				require.Len(t, manifest.Records, 2)
			}
			if scenario == "expired" {
				for _, record := range manifest.Records {
					require.True(t, time.Unix(record.Deadline.Seconds, int64(record.Deadline.Nanos)).Before(time.Now()), "deadline is the original admission cutoff")
				}
			}
			f.mu.Lock()
			if scenario == "task_changed" {
				f.target = "sip:changed@example.invalid"
			}
			if scenario == "destination_changed" {
				f.port++
			}
			f.mu.Unlock()
			products := f.listenMDF(t)
			if scenario != "no_approval" {
				restarted.config.LIDeliveryX3SpoolReplayManifest = path
			}
			require.NoError(t, restarted.startLIManager())
			require.Zero(t, liDeliveryClient.QueueDepth())
			select {
			case <-products:
				t.Fatal("unapproved or ineligible historical product reached the MDF")
			case <-time.After(30 * time.Millisecond):
			}
			require.NoError(t, restarted.Shutdown())
		})
	}
}

func TestProcessorPersistentX3NarrowingCommitWithoutNewPacket(t *testing.T) {
	f := newPersistentProcessorFixture(t)
	p := f.open(t)
	f.captureAndClose(t, p)
	before, err := p.liManager.GetTaskDetails(f.xid)
	require.NoError(t, err)
	// Narrow the authorization window without racing its actual expiry against
	// encrypted control commits. This test covers generation revocation; expiry
	// has separate coverage.
	end := time.Now().Add(time.Minute).UTC()
	require.NoError(t, p.liManager.ModifyTask(f.xid, &li.TaskModification{EndTime: &end}))
	current, err := p.liManager.GetTaskDetails(f.xid)
	require.NoError(t, err)
	require.Greater(t, current.ActivationGeneration, before.ActivationGeneration, "narrowing creates a new authorization generation")
	// No new packet is needed to revoke buffered product from the old generation.
	require.Eventually(t, func() bool { return liDeliveryClient.X3JournalStats().Persisted == 0 }, time.Second, 5*time.Millisecond)
	extended := time.Now().Add(time.Hour).UTC()
	require.NoError(t, p.liManager.ModifyTask(f.xid, &li.TaskModification{EndTime: &extended}))
	encodedBefore := p.getLIEncodingStats().X3Encoded
	packet := dirRTPPacket(52, dirUEAddr, dirUEPort, dirCoreAddr, dirCorePort)
	packet.Timestamp, packet.VoIPData.CallID = time.Now().UTC(), "new-call-after-cutoff"
	p.processLIPacketWithProvenance(packet, nil, []string{"li-" + f.xid.String() + "-0"})
	require.Equal(t, encodedBefore+1, p.getLIEncodingStats().X3Encoded, "fresh capture reaches the immutable client gate after the metadata extension")
	// Journal flush only waits for admitted journal work. Finalize the new call
	// first so its accepted RTP has left the asynchronous reorder buffer.
	result := p.callLifecycle.Finalize(packet.VoIPData.CallID, CallFinalizationProtocolComplete)
	require.True(t, result.Finalized)
	require.NoError(t, result.Err)
	require.NoError(t, liDeliveryClient.FlushPersistence(context.Background()))
	require.Equal(t, 1, liDeliveryClient.X3JournalStats().Persisted, "extension admits fresh capture in the new generation without resurrecting revoked backlog")
	require.NoError(t, p.Shutdown())
}

func TestProcessorPersistentX3PartialThenCompleteSnapshotReplay(t *testing.T) {
	f := newPersistentProcessorFixture(t)
	f.config.LIADMFReconcileInterval = 20 * time.Millisecond
	p := f.open(t)
	f.captureAndClose(t, p)
	original, err := p.liManager.GetTaskDetails(f.xid)
	require.NoError(t, err)
	require.NoError(t, p.Shutdown())

	f.mu.Lock()
	f.partialSnapshot = true
	f.mu.Unlock()
	restarted := f.open(t)
	path, manifest := exportProcessorX3Approval(t)
	require.Len(t, manifest.Records, 2)
	products := f.listenMDF(t)
	restarted.config.LIDeliveryX3SpoolReplayManifest = path
	require.NoError(t, restarted.startLIManager())
	require.False(t, restarted.liManager.ReplayTaskAuthorized(f.xid, original.ActivationGeneration), "a partial pull cannot authorize historical product")
	require.Equal(t, 2, liDeliveryClient.X3JournalStats().Held)
	require.Zero(t, liDeliveryClient.QueueDepth())
	current, err := restarted.liManager.GetTaskDetails(f.xid)
	require.NoError(t, err)
	require.Equal(t, original.StartTime, current.StartTime, "partial pull retains the known start")
	require.Equal(t, original.ActivationGeneration, current.ActivationGeneration)
	select {
	case <-products:
		t.Fatal("partial snapshot authorized historical X3")
	case <-time.After(30 * time.Millisecond):
	}

	f.mu.Lock()
	f.partialSnapshot = false
	f.mu.Unlock()
	require.Eventually(t, func() bool {
		return restarted.liManager.ReplayTaskAuthorized(f.xid, original.ActivationGeneration)
	}, 2*time.Second, 5*time.Millisecond, "only complete equivalent authorization confirms the persisted generation")
	require.NoError(t, liDeliveryClient.ReplayX3JournalManifest(path, restarted.authorizePersistentX3Replay))
	for range 2 {
		select {
		case product := <-products:
			require.Equal(t, f.xid, product.Header.XID)
		case <-time.After(5 * time.Second):
			t.Fatal("complete equivalent snapshot did not permit approved historical X3")
		}
	}
	require.NoError(t, restarted.Shutdown())
}
