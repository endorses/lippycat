//go:build tap || all

package processor

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func localPolicyTestOwners(t *testing.T, p *Processor, policy hunter.NoFilterPolicy) (*source.LocalSource, *filtering.LocalTarget, *hunter.ApplicationFilter) {
	t.Helper()
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{processorFinitePCAP(t, false)}, ProcessorID: p.config.ProcessorID, BatchSize: 1, BufferSize: 8, BatchBuffer: 1})
	app, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(app.Close)
	app.SetNoFilterPolicy(policy)
	require.NoError(t, app.SetSourceID(local.SourceID()))
	local.SetApplicationFilter(app)
	target := filtering.NewLocalTarget(filtering.LocalTargetConfig{SourceID: local.SourceID()})
	target.SetApplicationFilter(app)
	target.SetBPFUpdater(local)
	p.SetPacketSource(local)
	p.SetFilterTarget(target)
	return local, target, app
}

func TestLocalStartupPublishesAuthoritativeEmptyBeforeFiniteCapture(t *testing.T) {
	for _, mode := range []string{"ordinary", "local", "wait", "cached", "wait_with_local"} {
		for _, policy := range []hunter.NoFilterPolicy{hunter.NoFilterPolicyAllow, hunter.NoFilterPolicyDeny} {
			t.Run(mode+"/"+string(policy), func(t *testing.T) {
				cfg := Config{ProcessorID: "policy-tap", ListenAddr: "127.0.0.1:0", WriteFile: filepath.Join(t.TempDir(), "output.pcap")}
				if mode != "ordinary" {
					pki := newRelayTestPKI(t)
					_, cert, key := pki.identity(t, "authority")
					_, nodeCert, nodeKey := pki.identity(t, "policy-tap")
					cfg.TLSEnabled, cfg.TLSClientAuth = true, true
					cfg.TLSCAFile, cfg.TLSCertFile, cfg.TLSKeyFile = pki.caFile, nodeCert, nodeKey
					startup := mode
					if startup == "wait_with_local" {
						startup = "wait"
					}
					cfg.FilterPolicy = filterpolicy.Config{Mode: "shared", Domain: "capture", AuthorityID: "authority", TrustedCertFile: cert, SigningKeyFile: key, StateFile: filepath.Join(t.TempDir(), "private", "snapshot.pb"), Startup: startup}
				}
				p, err := newTestProcessor(t, cfg)
				require.NoError(t, err)
				local, target, app := localPolicyTestOwners(t, p, policy)
				if mode == "wait_with_local" {
					require.NoError(t, p.filterManager.Initialize())
					_, err = p.filterManager.Update(&management.Filter{Id: "operator-local", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "203.0.113.10", Enabled: true})
					require.NoError(t, err)
				}
				require.False(t, app.IsPolicyInitialized())
				var snapshot *management.SignedPolicySnapshot
				if mode == "cached" || mode == "wait" || mode == "wait_with_local" {
					snapshot, err = p.sharedPolicy.state.Verifier().Sign(p.sharedPolicy.signer, 1, nil)
					require.NoError(t, err)
				}
				if mode == "cached" {
					require.NoError(t, p.filterManager.Initialize())
					require.NoError(t, p.sharedPolicy.install(snapshot))
					require.True(t, app.IsPolicyInitialized(), "verified empty snapshot initializes before capture")
				}
				done := make(chan error, 1)
				go func() { done <- p.Start(t.Context()) }()
				if mode == "wait" || mode == "wait_with_local" {
					require.Eventually(t, func() bool { p.listenerMu.Lock(); defer p.listenerMu.Unlock(); return p.listener != nil }, 5*time.Second, time.Millisecond)
					require.False(t, app.IsPolicyInitialized(), "unsigned empty local store is not shared authority")
					require.False(t, local.IsStarted())
					require.NoError(t, p.sharedPolicy.install(snapshot))
				}
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("finite capture did not finish")
				}
				require.True(t, app.IsPolicyInitialized())
				require.EqualValues(t, 3, local.Stats().PacketsCaptured)
				expected := uint64(3)
				if policy == hunter.NoFilterPolicyDeny || mode == "wait_with_local" {
					expected = 0
				}
				if mode == "wait_with_local" {
					require.Len(t, target.GetActiveFilters(), 1)
					require.Equal(t, "operator-local", target.GetActiveFilters()[0].Id)
				}
				require.Equal(t, expected, p.GetStats().TotalPacketsReceived)
			})
		}
	}
}

type metadataBlockingFilter struct {
	*hunter.ApplicationFilter
	entered, release chan struct{}
	once             sync.Once
}

func (f *metadataBlockingFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	f.once.Do(func() { close(f.entered); <-f.release })
	return f.ApplicationFilter.MatchPacketWithIDs(packet)
}
func (f *metadataBlockingFilter) MatchPacketLevelWithIDs(packet gopacket.Packet) (bool, []string) {
	return f.MatchPacketWithIDs(packet)
}
func (f *metadataBlockingFilter) MatchPacket(packet gopacket.Packet) bool {
	matched, _ := f.MatchPacketWithIDs(packet)
	return matched
}

func TestFiniteTapMetadataRenewalPreservesCursorAndAnalysisOwners(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "metadata-tap", ListenAddr: "127.0.0.1:0", WriteFile: filepath.Join(t.TempDir(), "output.pcap")})
	require.NoError(t, err)
	local, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyAllow)
	blocking := &metadataBlockingFilter{ApplicationFilter: app, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(blocking.release) })
	t.Cleanup(release)
	local.SetApplicationFilter(blocking)
	require.NoError(t, p.filterManager.Initialize())
	filter := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true, Revision: 1}
	_, err = p.filterManager.Update(filter)
	require.NoError(t, err)
	radiusFilter := &management.Filter{Id: "radius", Type: management.FilterType_FILTER_RADIUS_COMPOUND, Enabled: true, Revision: 1, Radius: &management.RadiusFilterCriteria{GroupId: "group", TaskId: "task", TaskGeneration: 1, Scope: &management.RadiusScopeBinding{OperatorScope: "operator", ProfileRevision: "v1"}, Criteria: []*management.RadiusCriterion{{FilterId: "username", FilterRevision: 1, Kind: radius.PredicateUserName, Value: "alice"}}}}
	_, err = p.filterManager.Update(radiusFilter)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- p.Start(t.Context()) }()
	select {
	case <-blocking.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("finite source did not reach filter")
	}
	runtime := p.eventRuntime
	before := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	raw := make([]byte, 20)
	raw[0] = 1
	raw = append(raw, 1, 7)
	raw = append(raw, []byte("alice")...)
	raw[3] = byte(len(raw))
	message, err := radius.Decode(raw)
	require.NoError(t, err)
	observation := &radius.Observation{Message: message, Scope: radius.CaptureScope{OriginNodeID: p.config.ProcessorID, SourceID: local.SourceID(), Epoch: [16]byte{1}, OperatorScope: "operator", ProfileRevision: "v1"}, Capture: radius.CaptureInfo{ID: radius.Identity{Epoch: [16]byte{1}, Sequence: 1}}}
	matched, _, oldReferences := app.MatchRADIUSObservation(observation)
	require.True(t, matched)
	require.Len(t, oldReferences, 1)
	radiusRenewal := proto.Clone(radiusFilter).(*management.Filter)
	radiusRenewal.Revision = 2
	radiusRenewal.Radius.Criteria[0].FilterRevision = 2
	_, err = target.ApplyFilter(radiusRenewal)
	require.NoError(t, err)
	matched, _, currentReferences := app.MatchRADIUSObservation(observation)
	require.True(t, matched)
	require.Len(t, currentReferences, 1)
	require.False(t, app.RADIUSEvidenceCurrent(oldReferences[0]), "actual matcher must publish renewed criterion revisions")
	require.True(t, app.RADIUSEvidenceCurrent(currentReferences[0]))
	renewed := proto.Clone(filter).(*management.Filter)
	renewed.Revision = 2
	renewed.Description = "renewed"
	_, err = target.ApplyFilter(renewed)
	require.NoError(t, err, "equivalent metadata must not request prohibited finite replay")
	require.Equal(t, uint64(2), target.GetActiveFilters()[0].Revision)
	require.Same(t, runtime, p.eventRuntime)
	after := p.eventProducers.Assign(events.NewDNSEvent(events.Envelope{NodeID: p.config.ProcessorID})).Envelope()
	require.Equal(t, before.ProducerSessionID, after.ProducerSessionID)
	require.Equal(t, before.EventSequence+1, after.EventSequence)
	generationChange := proto.Clone(radiusRenewal).(*management.Filter)
	generationChange.Radius.TaskGeneration++
	require.Error(t, p.PublishLocalFilterMetadata(filtering.LocalFilterPolicy{BPFExpression: "(host 192.0.2.1) or " + local.RADIUSCaptureBPF(), Filters: []*management.Filter{renewed, generationChange}, ApplicationFilters: []*management.Filter{renewed, generationChange}}), "task generation is authority, not metadata")
	require.True(t, app.RADIUSEvidenceCurrent(currentReferences[0]))
	// The metadata receiver independently rejects a direct attempt to bypass
	// actual replacement through its narrower publication entry point.
	changed := proto.Clone(renewed).(*management.Filter)
	changed.Pattern = "192.0.2.2"
	retargeted := proto.Clone(renewed).(*management.Filter)
	retargeted.TargetHunters = []string{"another-source"}
	for _, candidate := range []filtering.LocalFilterPolicy{
		{Filters: []*management.Filter{changed}, ApplicationFilters: []*management.Filter{changed}, BPFExpression: "host 192.0.2.2"},
		{},
		{BPFExpression: "(host 192.0.2.1) or " + local.RADIUSCaptureBPF(), Filters: []*management.Filter{renewed, radiusRenewal}, ApplicationFilters: []*management.Filter{retargeted, radiusRenewal}},
		{BPFExpression: "(host 192.0.2.1) or " + local.RADIUSCaptureBPF(), Filters: []*management.Filter{retargeted, radiusRenewal}, ApplicationFilters: []*management.Filter{retargeted, radiusRenewal}},
	} {
		require.Error(t, p.PublishLocalFilterMetadata(candidate))
	}
	require.NoError(t, p.ctx.Err())
	release()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("metadata renewal stranded finite cursor")
	}
	require.EqualValues(t, 3, p.GetStats().TotalPacketsReceived, "each original completes once without replay")
	require.EqualValues(t, 3, local.Stats().PacketsCaptured)
	require.NoError(t, context.Cause(t.Context()))
}
