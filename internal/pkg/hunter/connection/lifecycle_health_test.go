//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	hunterfilter "github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestHealthLifecycleRequiresReadyOwnerAndPreservesFaultPrecedence(t *testing.T) {
	for _, state := range []string{"", "idle", "connecting", "negotiating", "retrying", "waiting", "future-state", "connected", "stopping", "stopped", "terminal"} {
		t.Run(state, func(t *testing.T) {
			calls := 0
			m := &Manager{ctx: t.Context(), statsCollector: &mockStatsCollector{}, config: Config{CaptureAuthorityAllowed: func(time.Time) bool { calls++; return true }}}
			m.status.State = state
			want := management.HunterStatus_STATUS_WARNING
			switch state {
			case "connected":
				want = management.HunterStatus_STATUS_HEALTHY
			case "stopping", "stopped":
				want = management.HunterStatus_STATUS_STOPPING
			case "terminal":
				want = management.HunterStatus_STATUS_ERROR
			}
			require.Equal(t, want, m.calculateStatus())
			if state == "connected" {
				require.Equal(t, 1, calls)
			} else {
				require.Zero(t, calls)
			}
			m.ctx = nil
			if state == "connected" {
				want = management.HunterStatus_STATUS_WARNING
			}
			require.Equal(t, want, m.calculateStatus(), "missing context is unavailable readiness, never a panic or inferred healthy state")
			m.config.HasTerminalFault = func() bool { return true }
			require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
			m.config.HasTerminalFault = nil
			m.config.HasSourceFault = func() bool { return true }
			require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m := &Manager{ctx: ctx, config: Config{CaptureAuthorityAllowed: func(time.Time) bool { t.Fatal("canceled owner must not query authorization"); return false }}}
	m.status.State = "connected"
	require.Equal(t, management.HunterStatus_STATUS_STOPPING, m.calculateStatus())
}

type healthLeaseRestarter struct{}

func (healthLeaseRestarter) Restart([]*management.Filter) error             { return nil }
func (healthLeaseRestarter) ApplyInitialFilters([]*management.Filter) error { return nil }

type healthLeaseDisconnect struct{}

func (healthLeaseDisconnect) MarkDisconnected() {}

type healthSnapshotConnection struct {
	snapshot *management.SignedPolicySnapshot
}

func (c healthSnapshotConnection) Invoke(_ context.Context, method string, _ any, result any, _ ...grpc.CallOption) error {
	if method != management.FilterPolicyService_GetSnapshot_FullMethodName {
		return errors.New("unexpected policy RPC")
	}
	proto.Merge(result.(proto.Message), c.snapshot)
	return nil
}
func (healthSnapshotConnection) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("unused policy stream")
}

func TestExpiredSignedGrantCannotAppearHealthyAndRenewalCannotEraseTerminalFault(t *testing.T) {
	cfg, signer := policyfixture.Config(t)
	cfg.Owner = "li"
	cfg = policyfixture.Encrypted(t, cfg)
	cfg.SigningKeyFile = ""
	filters := hunterfilter.New("edge", healthLeaseRestarter{}, healthLeaseDisconnect{})
	require.NoError(t, filters.InitializeSharedPolicy(cfg, []string{"bpf"}))
	t.Cleanup(func() { require.NoError(t, filters.CloseSharedPolicy()) })
	verifier, err := filterpolicy.NewVerifier(cfg)
	require.NoError(t, err)
	now := time.Now()
	install := func(revision uint64, grantUntil time.Time) {
		t.Helper()
		signed, err := verifier.SignSnapshot(signer, &management.PolicySnapshot{
			ProtocolVersion: 2, Domain: cfg.Domain, AuthorityId: cfg.AuthorityID, OwnerKind: "li", Revision: revision,
			CaptureAuthority: []byte("verified source authority"), ValidFromNs: now.Add(-time.Minute).UnixNano(), ValidUntilNs: now.Add(time.Minute).UnixNano(), SourceIds: []string{"edge"},
			SelectionGrants: []*management.CaptureSelectionGrant{{Id: "grant", Revision: revision, ProcessorId: "central", Scopes: []*management.CaptureSelectionScope{{HunterId: "edge"}}, NotBeforeNs: now.Add(-time.Second).UnixNano(), ExpiresAtNs: grantUntil.UnixNano(), Purpose: management.CaptureSelectionPurpose_CAPTURE_SELECTION_PURPOSE_MEDIA}},
		})
		require.NoError(t, err)
		require.NoError(t, filters.InitializePolicy(t.Context(), healthSnapshotConnection{signed}))
	}
	install(1, now.Add(time.Second))
	observedAt := time.Now()
	var terminal atomic.Bool
	m := &Manager{ctx: t.Context(), statsCollector: &mockStatsCollector{}, config: Config{HasTerminalFault: terminal.Load, CaptureAuthorityAllowed: func(time.Time) bool { return filters.CaptureAuthorityStatus(observedAt).Allowed }}}
	m.status.State = "connected"
	require.Equal(t, management.HunterStatus_STATUS_HEALTHY, m.calculateStatus())
	observedAt = now.Add(2 * time.Second)
	for range 3 {
		require.Equal(t, management.HunterStatus_STATUS_WARNING, m.calculateStatus())
	}
	require.NoError(t, m.ctx.Err(), "authorization degradation must not cancel delivery or install new authority")
	install(2, now.Add(30*time.Second))
	require.Equal(t, management.HunterStatus_STATUS_HEALTHY, m.calculateStatus(), "a real signed renewal recovers a nonterminal block")
	terminal.Store(true)
	install(3, now.Add(40*time.Second))
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus(), "authority renewal cannot clear an independently latched terminal fault")
}
