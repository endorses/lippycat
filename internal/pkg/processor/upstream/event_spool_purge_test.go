package upstream

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func eventRootPurgeFixture(t *testing.T) (EventSpoolRootPurgeConfig, []eventspool.Config) {
	t.Helper()
	config := EventSpoolRootPurgeConfig{Directory: privateUpstreamSpoolRoot(t), Destination: ownerTestBinding()}
	owner, err := prepareDestinationOwner(config.Directory, config.Destination)
	require.NoError(t, err)
	require.NoError(t, owner.Initialize(nil))
	require.NoError(t, owner.Close())
	var children []eventspool.Config
	for i, source := range []string{"edge-one", "edge-two"} {
		session := strings.Repeat(string(rune('a'+i)), 32)
		cfg := eventspool.Config{Directory: filepath.Join(config.Directory, identityPathPart(source), identityPathPart(session)), DestinationID: config.Destination.DestinationID, AuthoritySPKIFingerprint: config.Destination.AuthoritySPKIFingerprint}
		require.NoError(t, securestore.EnsureDir(cfg.Directory))
		spool, err := eventspool.Open(cfg)
		require.NoError(t, err)
		policy := eventspool.SessionPolicy{Version: 2, SourceNodeID: source, ProducerSessionID: session, DeliveryProfile: "reliable", SemanticRevision: 1, DestinationID: config.Destination.DestinationID, AuthoritySPKIFingerprint: config.Destination.AuthoritySPKIFingerprint}
		require.NoError(t, spool.BindSessionPolicy(policy))
		_, err = spool.RetainLosses([]*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, SourceNodeId: source, ProducerSessionId: session, Count: 4}})
		require.NoError(t, err)
		for j, sequence := range []uint64{1, 3} {
			batch, err := protoadapter.ToProtoBatch(source, session, uint64(j+1), []events.Event{routedDNS(source, session, sequence)}, nil, 1)
			require.NoError(t, err)
			result, err := spool.Enqueue(batch)
			require.NoError(t, err)
			require.True(t, result.Stored)
		}
		require.NoError(t, spool.Close())
		children = append(children, cfg)
	}
	return config, children
}

func assertPurgedEventChild(t *testing.T, cfg eventspool.Config) eventspool.SessionPolicy {
	t.Helper()
	spool, err := eventspool.OpenForAdministration(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	policy, present := spool.SessionPolicy()
	require.True(t, present)
	completion := spool.CompletionSnapshot()
	require.Equal(t, policy.SourceNodeID, completion.SourceNodeID)
	require.Equal(t, policy.ProducerSessionID, completion.ProducerSessionID)
	require.EqualValues(t, 2, completion.LastBatchSequence)
	require.EqualValues(t, 3, completion.LastEventSequence)
	require.EqualValues(t, 2, completion.RetiredBatchSequence)
	require.Zero(t, completion.Status.PendingRecords)
	require.Equal(t, destinationaccess.Blocked, completion.Status.DestinationAccess.Mode)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, completion.Status.DestinationAccess.Reason)
	loss := spool.LossMetadataSnapshot()
	require.Len(t, loss.Pending, 1)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_TRANSPORT, loss.Pending[0].Kind)
	require.EqualValues(t, 2, loss.Pending[0].ExactEvents)
	require.EqualValues(t, 2, loss.Pending[0].RangeUnits, "the unobserved event sequence 2 must not acquire fabricated loss")
	require.EqualValues(t, 4, loss.Pending[0].CountOnly)
	files, err := filepath.Glob(filepath.Join(cfg.Directory, "*.eventbatch"))
	require.NoError(t, err)
	require.Empty(t, files)
	return policy
}

func TestPurgeEventSpoolRootPreservesIndependentChildCustodyAndBinding(t *testing.T) {
	config, children := eventRootPurgeFixture(t)
	policies := make([]eventspool.SessionPolicy, len(children))
	for i, cfg := range children {
		spool, err := eventspool.OpenForAdministration(cfg)
		require.NoError(t, err)
		policies[i], _ = spool.SessionPolicy()
		require.NoError(t, spool.Close())
	}
	result, err := PurgeEventSpoolRoot(t.Context(), config)
	require.NoError(t, err)
	require.EqualValues(t, 2, result.ChildrenPurged)
	require.False(t, result.DestinationAccessPending)
	require.Equal(t, destinationaccess.Blocked, result.DestinationAccess.Mode)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, result.DestinationAccess.Reason)
	for i, cfg := range children {
		require.Equal(t, policies[i], assertPurgedEventChild(t, cfg))
	}
	owner, err := openAdministrativeDestinationOwner(config.Directory, config.Destination)
	require.NoError(t, err)
	require.Equal(t, result.DestinationAccess, owner.Status().DestinationAccess)
	require.NoError(t, owner.Close())
	result, err = PurgeEventSpoolRoot(t.Context(), config)
	require.NoError(t, err)
	require.EqualValues(t, 2, result.ChildrenPurged)
	for i, cfg := range children {
		require.Equal(t, policies[i], assertPurgedEventChild(t, cfg), "retry must preserve exact earlier loss without counting it again")
	}
}

func TestPurgeEventSpoolRootRefusesExistingOwnersBeforeBlocking(t *testing.T) {
	for _, active := range []string{"router", "child"} {
		t.Run(active, func(t *testing.T) {
			config, children := eventRootPurgeFixture(t)
			if active == "router" {
				manager := boundEventManager(t)
				manager.config.EventDestination = config.Destination
				router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: config.Directory, Destination: config.Destination})
				require.NoError(t, err)
				defer func() { require.NoError(t, router.Close(context.Background())) }()
			} else {
				spool, err := eventspool.Open(children[1])
				require.NoError(t, err)
				defer func() { require.NoError(t, spool.Close()) }()
			}
			before := destinationOwnerFiles(t, config.Directory)
			_, err := PurgeEventSpoolRoot(t.Context(), config)
			require.Error(t, err)
			require.Equal(t, before, destinationOwnerFiles(t, config.Directory))
		})
	}
}

func TestPurgeEventSpoolRootCancellationKeepsPartialProgressBlockedAndRetryable(t *testing.T) {
	config, children := eventRootPurgeFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result, err := purgeEventSpoolRoot(ctx, config, func(child administrativeEventChild) error {
		// Every child lock must already be held, even while the first child is
		// being purged. No producer can enter the remaining child halfway through.
		for _, cfg := range children {
			other, err := eventspool.OpenForAdministration(cfg)
			if other != nil {
				require.NoError(t, other.Close())
			}
			require.Error(t, err)
		}
		err := child.spool.PurgeForPolicy(child.policy, child.boundary.Status.DestinationAccess, child.boundary.LastBatchSequence)
		cancel()
		return err
	})
	require.ErrorIs(t, err, context.Canceled)
	require.EqualValues(t, 1, result.ChildrenPurged)
	require.Equal(t, destinationaccess.Blocked, result.DestinationAccess.Mode)
	untouched := 0
	for _, cfg := range children {
		spool, err := eventspool.OpenForAdministration(cfg)
		require.NoError(t, err)
		if spool.CompletionSnapshot().Status.PendingRecords == 2 {
			untouched++
		}
		require.NoError(t, spool.Close())
	}
	require.Equal(t, 1, untouched)
	result, err = PurgeEventSpoolRoot(t.Context(), config)
	require.NoError(t, err)
	require.EqualValues(t, 2, result.ChildrenPurged)
	for _, cfg := range children {
		assertPurgedEventChild(t, cfg)
	}
}

func TestPurgeEventSpoolRootRejectsMissingForeignOrMalformedAuthorityWithoutProvisioning(t *testing.T) {
	for _, failure := range []string{"missing root", "uninitialized", "missing lock", "foreign binding", "foreign child binding", "wrong identity path", "symlink"} {
		t.Run(failure, func(t *testing.T) {
			config, children := eventRootPurgeFixture(t)
			switch failure {
			case "missing root":
				config.Directory = filepath.Join(t.TempDir(), "not-created")
			case "uninitialized":
				config.Directory = privateUpstreamSpoolRoot(t)
			case "missing lock":
				require.NoError(t, os.Remove(filepath.Join(config.Directory, destinationLockName(destinationAccessCheckpointName))))
			case "foreign binding":
				config.Destination.AuthoritySPKIFingerprint = strings.Repeat("cd", 32)
			case "foreign child binding":
				source, session := "foreign", strings.Repeat("c", 32)
				cfg := eventspool.Config{Directory: filepath.Join(config.Directory, identityPathPart(source), identityPathPart(session)), DestinationID: "other-receiver", AuthoritySPKIFingerprint: strings.Repeat("cd", 32)}
				require.NoError(t, securestore.EnsureDir(cfg.Directory))
				spool, err := eventspool.Open(cfg)
				require.NoError(t, err)
				require.NoError(t, spool.BindSessionPolicy(eventspool.SessionPolicy{Version: 2, DestinationID: cfg.DestinationID, AuthoritySPKIFingerprint: cfg.AuthoritySPKIFingerprint, SourceNodeID: source, ProducerSessionID: session, DeliveryProfile: "reliable", SemanticRevision: 1}))
				require.NoError(t, spool.Close())
			case "wrong identity path":
				wrongPath := filepath.Join(filepath.Dir(children[0].Directory), identityPathPart("other-session"))
				require.NoError(t, os.Rename(children[0].Directory, wrongPath))
				// Normal recovery would collect this known temporary file. The
				// path/policy refusal must precede any recovery cleanup.
				require.NoError(t, os.WriteFile(filepath.Join(wrongPath, ".manifest-preserve-on-refusal"), []byte("preserve"), 0600))
			case "symlink":
				target := filepath.Join(t.TempDir(), "sentinel")
				require.NoError(t, os.WriteFile(target, []byte("preserve"), 0600))
				require.NoError(t, os.Symlink(target, filepath.Join(config.Directory, identityPathPart("other-node"))))
			}
			var before map[string]string
			if failure != "missing root" {
				before = destinationOwnerFiles(t, config.Directory)
			}
			_, err := PurgeEventSpoolRoot(t.Context(), config)
			require.Error(t, err)
			if failure == "missing root" {
				require.NoDirExists(t, config.Directory)
			} else {
				require.Equal(t, before, destinationOwnerFiles(t, config.Directory))
			}
		})
	}
}

func TestPurgeEventSpoolRootObservedNodeReplacementPreservesRemainingPayload(t *testing.T) {
	config, _ := eventRootPurgeFixture(t)
	held := filepath.Join(t.TempDir(), "held-node")
	var moved administrativeEventChild
	calls := 0
	result, err := purgeEventSpoolRoot(t.Context(), config, func(child administrativeEventChild) error {
		calls++
		if calls == 1 {
			// Move this child's node after upstream's path check. The child's
			// administration guard must independently refuse the changed path.
			moved = child
			require.NoError(t, os.Rename(child.nodePath, held))
			require.NoError(t, securestore.EnsureDir(child.nodePath))
		}
		return child.spool.PurgeForPolicy(child.policy, child.boundary.Status.DestinationAccess, child.boundary.LastBatchSequence)
	})
	require.Error(t, err)
	require.Zero(t, result.ChildrenPurged)
	require.Equal(t, destinationaccess.Blocked, result.DestinationAccess.Mode)
	require.NoError(t, os.Remove(moved.nodePath))
	require.NoError(t, os.Rename(held, moved.nodePath))
	cfg := eventspool.Config{Directory: moved.path, DestinationID: config.Destination.DestinationID, AuthoritySPKIFingerprint: config.Destination.AuthoritySPKIFingerprint}
	spool, err := eventspool.OpenForAdministration(cfg)
	require.NoError(t, err)
	require.EqualValues(t, 2, spool.CompletionSnapshot().Status.PendingRecords)
	require.NoError(t, spool.Close())
	_, err = PurgeEventSpoolRoot(t.Context(), config)
	require.NoError(t, err)
}

func TestPurgeEventSpoolRootChecksRemainingNodeBeforeCallingItsPurge(t *testing.T) {
	config, children := eventRootPurgeFixture(t)
	held := filepath.Join(t.TempDir(), "held-node")
	var moved eventspool.Config
	calls := 0
	result, err := purgeEventSpoolRoot(t.Context(), config, func(child administrativeEventChild) error {
		calls++
		require.Equal(t, 1, calls, "upstream must refuse the replaced node before invoking its child purge")
		if err := child.spool.PurgeForPolicy(child.policy, child.boundary.Status.DestinationAccess, child.boundary.LastBatchSequence); err != nil {
			return err
		}
		for _, cfg := range children {
			if cfg.Directory != child.path {
				moved = cfg
				break
			}
		}
		nodePath := filepath.Dir(moved.Directory)
		require.NoError(t, os.Rename(nodePath, held))
		require.NoError(t, securestore.EnsureDir(nodePath))
		return nil
	})
	require.Error(t, err)
	require.Equal(t, 1, calls)
	require.EqualValues(t, 1, result.ChildrenPurged)
	require.Equal(t, destinationaccess.Blocked, result.DestinationAccess.Mode)
	require.NoError(t, os.Remove(filepath.Dir(moved.Directory)))
	require.NoError(t, os.Rename(held, filepath.Dir(moved.Directory)))
	spool, err := eventspool.OpenForAdministration(moved)
	require.NoError(t, err)
	require.EqualValues(t, 2, spool.CompletionSnapshot().Status.PendingRecords)
	require.NoError(t, spool.Close())
	_, err = PurgeEventSpoolRoot(t.Context(), config)
	require.NoError(t, err)
}
