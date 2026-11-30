//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Observe retained logical state through the persistence contract, without
// exposing correlator internals or replacing its production clocks.
type remoteLogicalStore struct {
	mu      sync.Mutex
	records []li.StoredCallCorrelation
}

func (s *remoteLogicalStore) Load() ([]li.StoredCallCorrelation, error) {
	return s.snapshot(), nil
}
func (s *remoteLogicalStore) Save(records []li.StoredCallCorrelation) (securestore.Outcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append([]li.StoredCallCorrelation(nil), records...)
	return securestore.Committed, nil
}
func (s *remoteLogicalStore) Close() error { return nil }
func (s *remoteLogicalStore) snapshot() []li.StoredCallCorrelation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]li.StoredCallCorrelation(nil), s.records...)
}

func TestRemotePreparedLILogicalObservationDoesNotRenew(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "retained", true: "expired"}[expired], func(t *testing.T) {
			config := Config{ProcessorID: "remote-li-logical", ListenAddr: "localhost:0", MaxHunters: 1, LIEnabled: true}
			cert := filepath.Join("..", "..", "..", "test", "testcerts", "li")
			config.LIDeliveryTLSCertFile = filepath.Join(cert, "delivery-client-cert.pem")
			config.LIDeliveryTLSKeyFile = filepath.Join(cert, "delivery-client-key.pem")
			config.LIDeliveryTLSCAFile = filepath.Join(cert, "ca-cert.pem")
			config.LICallCorrelation = li.DefaultCallCorrelationConfig()
			config.LICallCorrelation.SessionHeaders = []string{"X-Test-Session"}
			config.LICallCorrelation.ResponseWait = true
			config.LICallCorrelation.ResponseWaitWindow = time.Hour
			config.LICallCorrelation.DecisionHorizon = time.Nanosecond
			p, err := newTestProcessor(t, config)
			require.NoError(t, err)
			p.ctx, p.cancel = context.WithCancel(t.Context())
			require.NoError(t, p.startLIManager())
			t.Cleanup(func() { require.NoError(t, p.Shutdown()) })

			port, products := correlationMDF(t)
			did, xid := uuid.New(), uuid.New()
			require.NoError(t, p.liManager.CreateDestination(&li.Destination{DID: did, Address: "127.0.0.1", Port: port, X2Enabled: true}))
			require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2Only}))
			task, err := p.liManager.GetTaskDetails(xid)
			require.NoError(t, err)
			filters := []string{"li-" + xid.String() + "-0"}

			// Replace only after the constructor's maintenance owner has joined.
			p.liStorage.correlationStopOnce.Do(func() { close(p.liStorage.correlationStop) })
			p.liStorage.correlationWorkers.Wait()
			require.NoError(t, p.liStorage.correlation.Close())
			last := time.Now().UTC().Add(-time.Minute)
			if expired {
				last = last.Add(-2 * time.Hour)
			}
			seed := li.StoredCallCorrelation{CallID: dirCallID, GroupID: 12345, LastActivity: last, CommonTasks: []li.CallCorrelationTask{{StateIncarnation: p.liStorage.correlationContext, XID: xid, Generation: task.ActivationGeneration}}}
			store := &remoteLogicalStore{records: []li.StoredCallCorrelation{seed}}
			p.liStorage.correlation, err = li.NewCallCorrelator(config.LICallCorrelation, time.Hour, store)
			require.NoError(t, err)

			// Use real physical owners and the real LI encoding/publication path.
			// The public capture scope remains separate from the logical Call-ID.
			p.preparedCallScopes.Store(true)
			p.preparedSessions = make(map[currentPacketKey]*preparedCallCapture)
			liveKey := scopedCallKey("live", dirCallID)
			live, err := p.callLifecycle.Admit(liveKey)
			require.NoError(t, err)
			live.Release()
			for _, method := range []string{"INVITE", "RESPONSE", "BYE", "UNKNOWN", "EOF"} {
				owner := "replay/remote-v1/logical-" + method
				key := currentPacketKey{source: "remote", session: method}
				capture := &preparedCallCapture{processor: p, external: true, scope: owner, sessionKey: key}
				p.preparedSessions[key] = capture
				p.initializePreparedLI(capture)
				id := dirCallID
				if method == "UNKNOWN" {
					id = "unretained-import"
				}
				packet := correlationIntegrationSIP(id, dirTargetURI, time.Unix(10, 9))
				if method == "RESPONSE" {
					packet = responseWaitTrying(packet)
				}
				packet.CaptureScope, packet.CaptureCallKey, packet.ReplayPass = owner, scopedCallKey(owner, id), 1
				// New transactions and headers in imported observations must not
				// add evidence even when they name an existing logical record.
				packet.VoIPData.ViaBranch += method
				if method == "BYE" {
					packet.VoIPData.Method, packet.VoIPData.CSeqMethod = "BYE", "BYE"
					packet.VoIPData.RawSIP = []byte(strings.ReplaceAll(string(packet.VoIPData.RawSIP), "INVITE", "BYE"))
					packet.RawData = packet.VoIPData.RawSIP
				}
				admission, err := p.callLifecycle.Admit(packet.CaptureCallKey)
				require.NoError(t, err)
				p.processLIPacketWithAdmission(packet, filters, nil, admission)
				admission.Release()
				product := responseWaitProduct(t, products)
				if !expired && method != "UNKNOWN" {
					require.Equal(t, seed.GroupID, product.Header.CorrelationID)
				} else {
					require.NotEqual(t, seed.GroupID, product.Header.CorrelationID)
				}
				require.Equal(t, x2x3.NewAttributeBuilder().Timestamp(packet.Timestamp).Value, x2x3.FindAttribute(product.Attributes, x2x3.AttrTimestamp).Value)
				if method == "BYE" {
					result := p.callLifecycle.Finalize(packet.CaptureCallKey, CallFinalizationProtocolComplete)
					require.True(t, result.Finalized)
					require.NoError(t, result.Err)
				}
				require.NoError(t, capture.Finish(t.Context()))
				require.False(t, p.callLifecycle.IsFinalized(liveKey))
				require.NoError(t, p.liStorage.correlation.Maintain())
				stats := p.liStorage.correlation.Stats()
				require.Zero(t, stats.Candidates)
				require.Zero(t, stats.Transactions)
				require.Zero(t, stats.PendingPackets)
				if expired {
					require.Zero(t, stats.Records, "import cannot resurrect expired logical evidence")
					require.Empty(t, store.snapshot())
				} else {
					require.Equal(t, 1, stats.Records)
					require.Equal(t, []li.StoredCallCorrelation{seed}, store.snapshot(), "imported SIP, BYE and EOF cannot refresh activity or set terminal expiry")
				}
			}
			if !expired {
				// A live sibling still uses the ordinary renewing path.
				livePacket := correlationIntegrationSIP(dirCallID, dirTargetURI, time.Now().UTC())
				livePacket.CaptureCallKey, livePacket.CaptureScope = liveKey, "live"
				p.processLIPacketWithProvenance(livePacket, filters, nil)
				require.Equal(t, seed.GroupID, responseWaitProduct(t, products).Header.CorrelationID)
				require.NoError(t, p.liStorage.correlation.Maintain())
				require.True(t, store.snapshot()[0].LastActivity.After(seed.LastActivity))
				require.True(t, p.callLifecycle.Finalize(liveKey, CallFinalizationProtocolComplete).Finalized)
				require.NoError(t, p.liStorage.correlation.Maintain())
				require.False(t, store.snapshot()[0].TerminalUntil.IsZero())
			}
		})
	}
}

func TestLILogicalFinalizationDistinguishesRemoteAndNativePasses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{path}})
	require.NoError(t, local.Start(t.Context()))
	require.NotEmpty(t, local.FirstCaptureEpoch())
	for _, owner := range []string{"replay/remote-v1/imported", "replay/first", "replay/later", "live"} {
		for _, reason := range []CallFinalizationReason{CallFinalizationProtocolComplete, CallFinalizationCaptureEnd, CallFinalizationIdleTimeout} {
			t.Run(owner+"/"+string(reason), func(t *testing.T) {
				seed := li.StoredCallCorrelation{CallID: "logical-call", GroupID: 12345, LastActivity: time.Now().UTC().Add(-time.Minute)}
				store := &remoteLogicalStore{records: []li.StoredCallCorrelation{seed}}
				correlator, err := li.NewCallCorrelator(li.DefaultCallCorrelationConfig(), time.Hour, store)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, correlator.Close()) })
				p := &Processor{liStorage: &liStoragePreparation{correlation: correlator}}
				p.preparedCallScopes.Store(true)
				p.packetSource = local
				scope := owner
				if owner == "replay/first" {
					scope = "replay/" + local.FirstCaptureEpoch()
				}
				p.finalizeLILogicalCall(CallFinalizationEvent{CallID: scopedCallKey(scope, seed.CallID), Reason: reason})
				require.NoError(t, correlator.Maintain())
				wantTerminal := owner == "live" || owner == "replay/first" && reason != CallFinalizationCaptureEnd
				require.Equal(t, wantTerminal, !store.snapshot()[0].TerminalUntil.IsZero())
			})
		}
	}
}

func TestRemotePreparedLICorrelationDoesNotAllocateEvidence(t *testing.T) {
	config := li.DefaultCallCorrelationConfig()
	config.SessionHeaders = []string{"X-Test-Session"}
	config.ResponseWait, config.ResponseWaitWindow = true, time.Hour
	correlator, err := li.NewCallCorrelator(config, time.Hour, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, correlator.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager := li.NewManager(li.ManagerConfig{Enabled: true}, nil)
	t.Cleanup(manager.Stop)
	sequencer := x2x3.NewSequencer(16)
	p := &Processor{ctx: ctx, liManager: manager, liStorage: &liStoragePreparation{correlation: correlator, sequencer: sequencer, matchedTargetFormat: li.MatchedTargetFormatBare,
		x2Encoder: x2x3.NewX2EncoderWithSequencer(sequencer, "", ""), x3Encoder: x2x3.NewX3EncoderWithSequencer(sequencer, "", ""), radiusEncoder: x2x3.NewRADIUSEncoder(sequencer, "", "", "")}}
	// initLIRuntime installs the production batch callback; restore its legacy
	// package globals after this isolated, nonparallel in-memory fixture.
	oldX2, oldX3, oldRadius, oldSequencer := liX2Encoder, liX3Encoder, liRADIUSEncoder, liSequencer
	oldManager, oldClient := liDeliveryMgr, liDeliveryClient
	oldBudget, oldWorkers, oldDirection := liReorderBudget, liReorderWorkers, liMediaDirection
	t.Cleanup(func() {
		liX2Encoder, liX3Encoder, liRADIUSEncoder, liSequencer = oldX2, oldX3, oldRadius, oldSequencer
		liDeliveryMgr, liDeliveryClient = oldManager, oldClient
		liReorderBudget, liReorderWorkers, liMediaDirection = oldBudget, oldWorkers, oldDirection
	})
	p.initLIRuntime()
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, manager.CreateDestination(&li.Destination{DID: did, Address: "mdf.example.invalid", Port: 9999, X2Enabled: true}))
	require.NoError(t, manager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2Only}))
	filter := []string{"li-" + xid.String() + "-0"}
	for _, response := range []bool{false, true} {
		owner := "replay/remote-v1/evidence"
		key := currentPacketKey{source: "remote"}
		capture := &preparedCallCapture{processor: p, external: true, scope: owner, sessionKey: key}
		p.initializePreparedLI(capture)
		p.preparedSessions = map[currentPacketKey]*preparedCallCapture{key: capture}
		packet := correlationIntegrationSIP("unretained", dirTargetURI, time.Unix(10, 9))
		if response {
			packet = responseWaitTrying(packet)
		}
		packet.CaptureScope, packet.ReplayPass = owner, 1
		before := p.getLIEncodingStats().X2Encoded
		p.processLIPacketWithProvenance(packet, filter, nil)
		require.NoError(t, capture.joinLI(t.Context()))
		require.Equal(t, before+1, p.getLIEncodingStats().X2Encoded, "authorized imports still reach the encoder")
		stats := correlator.Stats()
		require.Zero(t, stats.Records)
		require.Zero(t, stats.Candidates)
		require.Zero(t, stats.Transactions)
		require.Zero(t, stats.PendingPackets, "an imported response cannot open a live response wait")
	}
	// The native first pass retains ordinary logical evidence admission.
	native := correlationIntegrationSIP("native-first-pass", dirTargetURI, time.Now().UTC())
	native.CaptureScope, native.ReplayPass = "replay/native-first", 1
	p.processLIPacketWithProvenance(native, filter, nil)
	require.NoError(t, p.finishLICapturePass(t.Context(), native.CaptureScope))
	require.Equal(t, 1, correlator.Stats().Records)
	later := correlationIntegrationSIP("native-later-pass", dirTargetURI, time.Now().UTC())
	later.CaptureScope, later.ReplayPass = "replay/native-later", 2
	p.processLIPacketWithProvenance(later, filter, nil)
	require.NoError(t, p.finishLICapturePass(t.Context(), later.CaptureScope))
	require.Equal(t, 1, correlator.Stats().Records, "later native passes still use the nonrenewing path")
}
