//go:build all

package hunter

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type initialEventCommitApp struct {
	*ApplicationFilter
	fail error
}

func (a *initialEventCommitApp) PrepareFiltersStateChecked(filters []*management.Filter, initialized bool) (sharedfilter.PreparedApplicationPolicy, error) {
	token, err := a.ApplicationFilter.PrepareFiltersStateChecked(filters, initialized)
	if err != nil {
		return token, err
	}
	return &initialEventCommitCandidate{PreparedApplicationPolicy: token, fail: a.fail}, nil
}

type initialEventCommitCandidate struct {
	sharedfilter.PreparedApplicationPolicy
	fail error
}

func (c *initialEventCommitCandidate) Commit() error {
	if c.fail != nil {
		return c.fail
	}
	return c.PreparedApplicationPolicy.Commit()
}
func (c *initialEventCommitCandidate) ValidateBaseline() error {
	if b, ok := c.PreparedApplicationPolicy.(sharedfilter.PreparedApplicationPolicyBaseline); ok {
		return b.ValidateBaseline()
	}
	return nil
}

// Initial event publication has a constructed runtime and retained event spool,
// but no analysis consumer yet. Neither is permission to rotate durable identity
// or drain via a consumer that waits for the connection's accepted mode.
func TestInitialEventPolicyDiscardsPrepolicyBytesWithoutRotatingDurableSession(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cached, fail bool
	}{{name: "first_success"}, {name: "first_commit_rejected", fail: true}, {name: "cached_changed", cached: true}, {name: "cached_changed_commit_rejected", cached: true, fail: true}} {
		t.Run(tc.name, func(t *testing.T) {
			failCommit := tc.fail
			h, err := New(eventFixtureConfig(t, Config{HunterID: "initial-event-edge", ProcessorAddr: "127.0.0.1:55555", ForwardMode: "events", SupportedFilterTypes: []string{"bpf", "ip_address", "http_host"}, NoFilterPolicy: "allow", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "reliable", HTTPEvents: httpEventConfigFixture(), CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 8}))
			require.NoError(t, err)
			h.ctx, h.cancel = context.WithTimeout(context.Background(), 5*time.Second)
			t.Cleanup(func() { h.cancel(); require.NoError(t, h.Close()) })
			source, session := h.config.HunterID, "30313233343536373839616263646566"
			seed, err := eventspool.Open(eventspool.Config{Directory: h.config.EventSpoolDir, DestinationID: h.config.EventDestination.DestinationID, AuthoritySPKIFingerprint: h.config.EventDestination.AuthoritySPKIFingerprint})
			require.NoError(t, err)
			policy := h.eventSessionPolicy(session)
			require.NoError(t, seed.BindSessionPolicy(policy))
			event := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: source, ProducerSessionID: session, EventSequence: 7, EventID: events.DeliveryEventID(source, session, 7), UID: "retained", Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 53000, DestinationPort: 53}, CaptureScope: events.CaptureScopeFiltered})
			batch, err := protoadapter.ToProtoBatch(source, session, 3, []events.Event{event}, nil, 1)
			require.NoError(t, err)
			result, err := seed.Enqueue(batch)
			require.NoError(t, err)
			require.True(t, result.Stored)
			retained := seed.Batches()[0]
			require.NoError(t, seed.Close())
			require.NoError(t, h.initializeEventForwarding())
			t.Cleanup(func() {
				h.eventRuntime.Close()
				require.NoError(t, h.eventDispatcher.Close(context.Background()))
				require.NoError(t, h.eventSpool.Close())
			})
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			af.SetNoFilterPolicy(NoFilterPolicyAllow)
			require.NoError(t, af.SetHTTPSelectionEnabled(true))
			h.applicationFilter = af
			app := &initialEventCommitApp{ApplicationFilter: af}
			h.filterManager.SetApplicationFilterUpdater(app)
			_, err = h.finalizeFilterCapabilities()
			require.NoError(t, err)
			if tc.cached {
				require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{{Id: "host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "old.test", Enabled: true}}))
				require.True(t, af.IsPolicyInitialized(), "model a complete cached authority installed before source activation")
			}
			if failCommit {
				app.fail = errors.New("initial matcher commit rejected")
			}
			require.NoError(t, h.captureManager.Start(nil))
			t.Cleanup(h.captureManager.Stop)
			runtime, dispatcher, forwarder := h.eventRuntime, h.eventDispatcher, h.eventForwarder
			old := eventFixtureInActiveCapture(t, h, httpIngressOriginal(t, 100, "GET /old HTTP/1.1\r\nHost: selected.test\r\n\r\n"))
			require.True(t, h.captureManager.GetPacketBuffer().Send(old))
			require.Equal(t, tc.cached, af.IsPolicyInitialized())
			initialEpoch := h.captureManager.ActiveCaptureEpoch()
			require.Error(t, h.filterManager.SetInitialFilters([]*management.Filter{{Id: "malformed", Type: management.FilterType_FILTER_BPF, Pattern: "tcp and (", Enabled: true}}))
			require.Equal(t, initialEpoch, h.captureManager.ActiveCaptureEpoch(), "malformed preflight cannot change source authority")
			require.Equal(t, tc.cached, af.IsPolicyInitialized())
			var replacement []*management.Filter
			if tc.cached {
				replacement = []*management.Filter{{Id: "host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "selected.test", Enabled: true}}
			}
			err = h.filterManager.SetInitialFilters(replacement)
			if err == nil && tc.cached {
				err = h.filterManager.ApplyPendingInitialE()
			}
			if failCommit {
				require.ErrorIs(t, err, app.fail)
				require.Equal(t, tc.cached, af.IsPolicyInitialized())
			} else {
				require.NoError(t, err)
				require.True(t, af.IsPolicyInitialized())
			}
			require.Same(t, runtime, h.eventRuntime)
			require.Same(t, dispatcher, h.eventDispatcher)
			require.Same(t, forwarder, h.eventForwarder)
			gotSource, gotSession, gotEvent, gotBatch, err := h.eventSpool.RecoveryState()
			require.NoError(t, err)
			require.Equal(t, source, gotSource)
			require.Equal(t, session, gotSession)
			require.EqualValues(t, 7, gotEvent)
			require.EqualValues(t, 3, gotBatch)
			gotPolicy, ok := h.eventSpool.SessionPolicy()
			require.True(t, ok)
			require.Equal(t, policy, gotPolicy)
			require.Len(t, h.eventSpool.Batches(), 1)
			require.True(t, proto.Equal(retained, h.eventSpool.Batches()[0]))
			require.Zero(t, h.captureManager.GetPacketBuffer().Snapshot().TotalLength(), "initial boundary must settle prepolicy queue without an analyzer")
			h.analyzeEventPacket(old)
			require.Zero(t, runtime.Stats().Observed, "old originals cannot seed the initialized event runtime")
			if failCommit {
				app.fail = nil
				require.NoError(t, h.filterManager.SetInitialFilters(replacement), "corrected first publication can retry without rotating durable identity")
				if tc.cached {
					require.NoError(t, h.filterManager.ApplyPendingInitialE())
				}
				require.True(t, af.IsPolicyInitialized())
				_, retrySession, retryEvent, retryBatch, retryErr := h.eventSpool.RecoveryState()
				require.NoError(t, retryErr)
				require.Equal(t, session, retrySession)
				require.EqualValues(t, 7, retryEvent)
				require.EqualValues(t, 3, retryBatch)
				require.Same(t, runtime, h.eventRuntime)
				require.True(t, proto.Equal(retained, h.eventSpool.Batches()[0]))
			}
			if !failCommit {
				current := eventFixtureInActiveCapture(t, h, httpIngressOriginal(t, 200, "GET /new HTTP/1.1\r\nHost: selected.test\r\n\r\n"))
				h.analyzeEventPacket(current)
				require.EqualValues(t, 1, runtime.Stats().Observed, "new-policy originals reach the preserved runtime")
			}
		})
	}
}
