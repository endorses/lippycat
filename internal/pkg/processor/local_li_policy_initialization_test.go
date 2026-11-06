//go:build (tap || all) && li && linux

package processor

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Use the real protected LI owner, ADMF sync and local finite source. The shared
// signing key owns handover publication; it never replaces local task ownership.
func localLIInitializationFixture(t *testing.T, startup string, includeTask bool) *persistentProcessorFixture {
	t.Helper()
	f := newPersistentProcessorFixture(t)
	f.includeTask = includeTask
	pki := newRelayTestPKI(t)
	_, cert, key := pki.identity(t, "local-li")
	f.config.ProcessorID, f.config.ListenAddr = "local-li", "127.0.0.1:0"
	f.config.TLSEnabled, f.config.TLSClientAuth = true, true
	f.config.TLSCAFile, f.config.TLSCertFile, f.config.TLSKeyFile = pki.caFile, cert, key
	config, _ := policyfixture.Config(t)
	config.Owner, config.Startup = "li", startup
	config.StorageProtection = "encrypted"
	config.StorageKeys = securestore.KeyConfig{Active: storageKeyRef(t, "local-li-policy", 29)}
	require.NoError(t, filterpolicy.Initialize(config))
	f.config.FilterPolicy = config
	f.config.LIHandover = li.HandoverConfig{Enabled: true, LeaseDuration: time.Minute, SourceIDs: []string{"local"}}
	f.config.WriteFile = filepath.Join(t.TempDir(), "output.pcap")
	return f
}

func TestLILocalEmptyPolicyInitializesOnlyAfterVerifiedSnapshot(t *testing.T) {
	for _, policy := range []hunter.NoFilterPolicy{hunter.NoFilterPolicyAllow, hunter.NoFilterPolicyDeny} {
		t.Run(string(policy), func(t *testing.T) {
			f := localLIInitializationFixture(t, "wait", false)
			p := f.open(t)
			_, target, app := localPolicyTestOwners(t, p, policy)
			require.NoError(t, p.filterManager.Initialize())
			require.NoError(t, p.startSharedPolicy(t.Context()))
			require.False(t, app.IsPolicyInitialized())
			require.False(t, target.IsPolicyInitialized())
			require.False(t, p.sharedPolicyAdmissionReady())
			signed, err := p.sharedPolicy.state.Verifier().Sign(p.sharedPolicy.signer, 1, nil)
			require.NoError(t, err)
			invalid := proto.Clone(signed).(*management.SignedPolicySnapshot)
			invalid.Signature[0] ^= 1
			require.Error(t, p.sharedPolicy.install(invalid))
			require.False(t, app.IsPolicyInitialized(), "an invalid first snapshot cannot publish an empty matcher")
			require.False(t, target.IsPolicyInitialized())
			require.NoError(t, p.sharedPolicy.install(signed))
			require.True(t, app.IsPolicyInitialized())
			require.True(t, target.IsPolicyInitialized())
			require.True(t, p.sharedPolicyAdmissionReady())
			require.False(t, p.sharedPolicy.localAuthorityReady.Load(), "verified cache does not reconcile the live LI task owner")
			require.ErrorIs(t, p.validateLICapturePolicy(&data.PacketBatch{HunterId: "local", Packets: []*data.CapturedPacket{{TimestampNs: time.Now().UnixNano()}}}), li.ErrCaptureAuthority, "empty app fallback never supplies missing LI capture proof")
		})
	}
}

func TestLILocalFiniteStartupPublishesEmptyWaitAndCachedPolicy(t *testing.T) {
	for _, startup := range []string{"wait", "cached"} {
		for _, policy := range []hunter.NoFilterPolicy{hunter.NoFilterPolicyAllow, hunter.NoFilterPolicyDeny} {
			t.Run(startup+"/"+string(policy), func(t *testing.T) {
				f := localLIInitializationFixture(t, startup, false)
				if startup == "cached" {
					state, err := filterpolicy.Open(f.config.FilterPolicy)
					require.NoError(t, err)
					signer, err := state.Verifier().ReadSigner(f.config.FilterPolicy.SigningKeyFile)
					require.NoError(t, err)
					signed, err := state.Verifier().Sign(signer, 1, nil)
					require.NoError(t, err)
					require.NoError(t, state.Accept(signed, func(*management.PolicySnapshot) error { return nil }))
					require.NoError(t, state.Close())
				}
				p := f.open(t)
				local, target, app := localPolicyTestOwners(t, p, policy)
				require.False(t, app.IsPolicyInitialized())
				done := make(chan error, 1)
				go func() { done <- p.Start(t.Context()) }()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(10 * time.Second):
					t.Fatal("LI finite startup did not finish")
				}
				require.True(t, app.IsPolicyInitialized())
				require.True(t, target.IsPolicyInitialized())
				require.True(t, p.sharedPolicy.localAuthorityReady.Load(), "actual startup reconciles ADMF owner before capture")
				signed := p.sharedPolicy.state.Latest()
				require.NotNil(t, signed)
				require.Equal(t, "li", signed.Snapshot.OwnerKind)
				require.Empty(t, signed.Snapshot.Filters)
				require.NotEmpty(t, signed.Snapshot.CaptureAuthority)
				require.Empty(t, target.GetActiveFilters())
				require.EqualValues(t, 3, local.Stats().PacketsCaptured)
				expected := uint64(3)
				if policy == hunter.NoFilterPolicyDeny {
					expected = 0
				}
				require.Equal(t, expected, p.GetStats().TotalPacketsReceived)
			})
		}
	}
}

func TestLILocalVerifiedPublicationPreservesCurrentTaskAndOrdinarySelectors(t *testing.T) {
	f := localLIInitializationFixture(t, "wait", true)
	p := f.open(t)
	local, target, app := localPolicyTestOwners(t, p, hunter.NoFilterPolicyDeny)
	blocking := &metadataBlockingFilter{ApplicationFilter: app, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(blocking.release) })
	t.Cleanup(release)
	local.SetApplicationFilter(blocking)
	require.NoError(t, p.filterManager.Initialize())
	ordinary := &management.Filter{Id: "operator-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
	_, err := p.filterManager.Update(ordinary)
	require.NoError(t, err)
	require.False(t, app.IsPolicyInitialized())
	done := make(chan error, 1)
	go func() { done <- p.Start(t.Context()) }()
	select {
	case <-blocking.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("LI active-task source did not reach first packet")
	}
	var ids []string
	for _, filter := range target.GetActiveFilters() {
		ids = append(ids, filter.Id)
	}
	require.Contains(t, ids, ordinary.Id)
	require.Contains(t, ids, "li-"+f.xid.String()+"-0")
	require.True(t, p.sharedPolicy.localAuthorityReady.Load())
	// A trusted cached snapshot is distribution evidence, not permission to
	// overwrite actual local tasks or to remove independent ordinary selectors.
	signed, err := p.sharedPolicy.state.Verifier().Sign(p.sharedPolicy.signer, p.sharedPolicy.installedRevision.Load()+1, nil)
	require.NoError(t, err)
	require.NoError(t, p.sharedPolicy.install(signed))
	require.Len(t, target.GetActiveFilters(), len(ids))
	for _, filter := range target.GetActiveFilters() {
		require.Contains(t, ids, filter.Id)
	}
	release()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("LI active-task finite startup did not finish")
	}
	require.EqualValues(t, 3, local.Stats().PacketsCaptured)
	require.EqualValues(t, 3, p.GetStats().TotalPacketsReceived)
}
