package upstream

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func destinationOwnerTree(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[relative] = string(raw)
		return nil
	}))
	return files
}

func TestDestinationOwnerEmptyRootRestartCASAndExclusion(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.Empty(t, router.routes)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	first := router.DestinationAccessStatus().DestinationAccess
	require.Equal(t, destinationaccess.Blocked, first.Mode)
	secondOwner, err := NewEventRouter(manager, config)
	require.Error(t, err)
	require.Nil(t, secondOwner)
	require.NoError(t, router.Close(context.Background()))
	router, err = NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.Equal(t, first, router.DestinationAccessStatus().DestinationAccess)
	require.Empty(t, router.routes)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonPermissionDenied))
	second := router.DestinationAccessStatus().DestinationAccess
	require.NotEqual(t, first.Generation, second.Generation)
	require.ErrorIs(t, router.EnableDestinationAfterAuthentication(manager.config.EventDestination, first), destinationaccess.ErrStateChanged)
	wrong := manager.config.EventDestination
	wrong.DestinationID = "another-destination"
	require.ErrorIs(t, router.EnableDestinationAfterAuthentication(wrong, second), eventspool.ErrDestinationBinding)
	require.Equal(t, second, router.DestinationAccessStatus().DestinationAccess)
	require.NoError(t, router.EnableDestinationAfterAuthentication(manager.config.EventDestination, second))
	enabled := router.DestinationAccessStatus().DestinationAccess
	require.Equal(t, destinationaccess.Enabled, enabled.Mode)
	require.Equal(t, second.Generation, enabled.Generation)
}

func TestDestinationOwnerEmptyRootBindingRefusalPreservesBytes(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, router.Close(context.Background()))
	before := destinationOwnerTree(t, config.SpoolDirectory)
	require.NotEmpty(t, before)
	for _, field := range []string{"destination", "authority"} {
		t.Run(field, func(t *testing.T) {
			changed := manager.config
			if field == "destination" {
				changed.EventDestination.DestinationID = "other"
			} else {
				changed.EventDestination.AuthoritySPKIFingerprint = strings.Repeat("0", 64)
			}
			other := NewManager(changed, nil)
			defer other.Disconnect()
			failed, err := NewEventRouter(other, config)
			require.Nil(t, failed)
			require.ErrorIs(t, err, eventspool.ErrDestinationBinding)
			require.Equal(t, before, destinationOwnerTree(t, config.SpoolDirectory))
		})
	}
}

func TestDestinationOwnerBlockedNewProducerRetainsLossAndRestartsBeforeSend(t *testing.T) {
	config := eventDestinationConfig(t)
	service := newDestinationEventService(t, config.EventDestination)
	config.Address = startDestinationEventService(t, config, service)
	config.Failover.AttemptTimeout = 2 * time.Second
	manager := NewManager(config, nil)
	t.Cleanup(manager.Disconnect)
	routerConfig := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, routerConfig)
	require.NoError(t, err)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := router.DestinationAccessStatus().DestinationAccess
	const node, session = "blocked-source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	// The already assigned delivery identity remains reportable as exact loss.
	require.NoError(t, router.Flush(t.Context()))
	route := router.routes[eventRouteKey{node, session}]
	require.NotNil(t, route)
	batches := route.spool.Batches()
	require.NotEmpty(t, batches)
	for _, batch := range batches {
		require.Empty(t, batch.Events)
	}
	require.Equal(t, uint64(1), batches[0].Stats.Losses[0].EventSequenceRanges[0].First)
	require.Equal(t, uint64(1), batches[0].Stats.Losses[0].EventSequenceRanges[0].Last)
	require.NoError(t, router.Close(context.Background()))
	router, err = NewEventRouter(manager, routerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	require.NoError(t, manager.connectAndRegister())
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, "40414243444546474849616263646566", 1)))
	require.NoError(t, router.EnableDestinationAfterAuthentication(config.EventDestination, blocked))
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, "50515253545556575859616263646566", 1)))
	// Loss-only controls may arrive first. Successful re-enable is demonstrated
	// by a real authenticated receiver observing the new producer payload.
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case message := <-service.messages:
			if batch := message.GetBatch(); batch != nil && len(batch.Events) > 0 {
				require.Equal(t, "50515253545556575859616263646566", batch.ProducerSessionId)
				return
			}
		case <-deadline.C:
			t.Fatal("authenticated re-enable did not deliver new producer payload")
		}
	}
}

func TestDestinationOwnerCorruptGuardRejectsBeforeChildRecovery(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	const node, session = "retained-source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	require.NoError(t, router.Close(context.Background()))
	guard := filepath.Join(config.SpoolDirectory, "!destination-access-format", "!owner", "manifest.json")
	require.NoError(t, os.WriteFile(guard, []byte("corrupt access format guard"), 0600))
	before := destinationOwnerTree(t, config.SpoolDirectory)
	failed, err := NewEventRouter(manager, config)
	require.Nil(t, failed)
	require.Error(t, err)
	require.Equal(t, before, destinationOwnerTree(t, config.SpoolDirectory))
	require.Zero(t, manager.GetPoolStats().TotalConnections)
}

func TestDestinationOwnerInheritsLegacyChildBlockBeforeRouteStartup(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes"), Destination: manager.config.EventDestination}
	const node, session = "legacy-source", "30313233343536373839616263646566"
	// Provision a bound child directly, as written before a shared root owner.
	template := &EventRouter{manager: manager, config: config}
	child, err := eventspool.Open(template.spoolConfig(filepath.Join(config.SpoolDirectory, identityPathPart(node), identityPathPart(session))))
	require.NoError(t, err)
	require.NoError(t, child.BindSessionPolicy(template.sessionPolicy(node, session)))
	batch, err := protoadapter.ToProtoBatch(node, session, 1, []events.Event{routedDNS(node, session, 1)}, nil, 1)
	require.NoError(t, err)
	_, err = child.Enqueue(batch)
	require.NoError(t, err)
	require.NoError(t, child.BlockDestination(destinationaccess.ReasonPermissionDenied))
	require.NoError(t, child.Close())
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.Equal(t, destinationaccess.Blocked, router.DestinationAccessStatus().DestinationAccess.Mode)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, router.DestinationAccessStatus().DestinationAccess.Reason)
	require.NotNil(t, router.routes[eventRouteKey{node, session}])
	require.True(t, router.routes[eventRouteKey{node, session}].spool.HasPending())
	require.Zero(t, manager.GetPoolStats().TotalConnections)
}

func TestDestinationOwnerRecoveredPayloadWaitsForAuthenticatedExplicitEnable(t *testing.T) {
	config := eventDestinationConfig(t)
	service := newDestinationEventService(t, config.EventDestination)
	config.Address = startDestinationEventService(t, config, service)
	config.Failover.AttemptTimeout = 2 * time.Second
	manager := NewManager(config, nil)
	t.Cleanup(manager.Disconnect)
	routerConfig := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, routerConfig)
	require.NoError(t, err)
	const node, session = "retained-source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	original := proto.Clone(router.routes[eventRouteKey{node, session}].spool.Batches()[0])
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := router.DestinationAccessStatus().DestinationAccess
	require.NoError(t, router.Close(context.Background()))
	router, err = NewEventRouter(manager, routerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	require.Equal(t, blocked, router.DestinationAccessStatus().DestinationAccess)
	require.NoError(t, manager.connectAndRegister())
	// Seeing the actual producer Open proves that this route authenticated and
	// reached its sender, independently of the payload-free readiness probe.
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	opened := false
	for !opened {
		select {
		case message := <-service.messages:
			require.Nil(t, message.GetBatch())
			opened = message.GetOpen() != nil
		case <-timer.C:
			t.Fatal("recovered route did not open")
		}
	}
	select {
	case message := <-service.messages:
		require.Nil(t, message.GetBatch(), "blocked recovered sender handed off ordinary payload")
	case <-time.After(100 * time.Millisecond):
	}
	frontier, err := router.routes[eventRouteKey{node, session}].spool.OfferedThrough(node, session)
	require.NoError(t, err)
	require.Zero(t, frontier)
	require.NoError(t, router.EnableDestinationAfterAuthentication(config.EventDestination, blocked))
	delivered := nextDestinationBatch(t, service)
	require.True(t, proto.Equal(original, delivered), "explicit authenticated enable must preserve retained producer identity and bytes")
}

func TestDestinationOwnerMissingCheckpointAndGuardCannotDefaultEnable(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, router.Close(context.Background()))
	require.NoError(t, os.Remove(filepath.Join(config.SpoolDirectory, destinationAccessCheckpointName)))
	require.NoError(t, os.RemoveAll(filepath.Join(config.SpoolDirectory, destinationAccessGuardDirectory)))
	entries, err := os.ReadDir(config.SpoolDirectory)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, destinationLockName(destinationAccessCheckpointName), entries[0].Name())
	before := destinationOwnerTree(t, config.SpoolDirectory)
	failed, err := NewEventRouter(manager, config)
	require.Nil(t, failed)
	require.Error(t, err)
	require.Equal(t, before, destinationOwnerTree(t, config.SpoolDirectory), "lost access metadata cannot silently initialize enabled state")
}

func TestDestinationOwnerLegacySessionSymlinkRefusesBeforeRootPublication(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Destination: manager.config.EventDestination}
	const node, session = "legacy-linked-source", "30313233343536373839616263646566"
	outside := filepath.Join(privateUpstreamSpoolRoot(t), "outside-child")
	template := &EventRouter{manager: manager, config: config}
	child, err := eventspool.Open(template.spoolConfig(outside))
	require.NoError(t, err)
	require.NoError(t, child.BindSessionPolicy(template.sessionPolicy(node, session)))
	batch, err := protoadapter.ToProtoBatch(node, session, 1, []events.Event{routedDNS(node, session, 1)}, nil, 1)
	require.NoError(t, err)
	_, err = child.Enqueue(batch)
	require.NoError(t, err)
	require.NoError(t, child.BlockDestination(destinationaccess.ReasonPermissionDenied))
	require.NoError(t, child.Close())
	outsideBefore := destinationOwnerTree(t, outside)
	nodePath := filepath.Join(config.SpoolDirectory, identityPathPart(node))
	require.NoError(t, os.Mkdir(nodePath, 0700))
	linkedSession := filepath.Join(nodePath, identityPathPart(session))
	require.NoError(t, os.Symlink(outside, linkedSession))
	failed, err := NewEventRouter(manager, config)
	require.Nil(t, failed)
	require.Error(t, err)
	require.Equal(t, outsideBefore, destinationOwnerTree(t, outside))
	target, err := os.Readlink(linkedSession)
	require.NoError(t, err)
	require.Equal(t, outside, target)
	entries, err := os.ReadDir(config.SpoolDirectory)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, identityPathPart(node), entries[0].Name())
	for _, name := range []string{destinationAccessCheckpointName, destinationAccessGuardDirectory, destinationLockName(destinationAccessCheckpointName)} {
		_, err = os.Lstat(filepath.Join(config.SpoolDirectory, name))
		require.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestDestinationOwnerNewSessionSymlinkCannotMutateOutsideSpool(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "routes")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	const node, session = "new-linked-source", "30313233343536373839616263646566"
	outside := privateUpstreamSpoolRoot(t)
	outsideBefore := destinationOwnerTree(t, outside)
	nodePath := filepath.Join(config.SpoolDirectory, identityPathPart(node))
	require.NoError(t, os.Mkdir(nodePath, 0700))
	linkedSession := filepath.Join(nodePath, identityPathPart(session))
	require.NoError(t, os.Symlink(outside, linkedSession))
	t.Cleanup(func() {
		require.NoError(t, os.Remove(linkedSession))
		require.NoError(t, router.Close(context.Background()))
	})
	require.Error(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	require.Empty(t, router.routes)
	require.Equal(t, outsideBefore, destinationOwnerTree(t, outside), "new-route recovery must not follow a session symlink")
	target, err := os.Readlink(linkedSession)
	require.NoError(t, err)
	require.Equal(t, outside, target)
}

func TestDestinationOwnerMovedRootFreezesLossCustodyMutation(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(privateUpstreamSpoolRoot(t), "routes")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	const node, session = "moved-root-source", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	require.NoError(t, router.BlockDestination(destinationaccess.ReasonOperatorBlock))
	moved := config.SpoolDirectory + "-moved"
	require.NoError(t, os.Rename(config.SpoolDirectory, moved))
	require.NoError(t, os.Mkdir(config.SpoolDirectory, 0700))
	before := destinationOwnerTree(t, moved)
	router.HandleFailedEvent(routedDNS(node, session, 2))
	require.ErrorIs(t, router.Flush(t.Context()), eventspool.ErrDurabilityUncertain)
	require.Empty(t, destinationOwnerTree(t, config.SpoolDirectory), "lost root ownership cannot create replacement custody files")
	require.Equal(t, before, destinationOwnerTree(t, moved), "loss custody cannot mutate through retained child handles after root replacement")
	require.ErrorIs(t, router.Close(context.Background()), eventspool.ErrDurabilityUncertain)
	require.NoError(t, router.Close(context.Background()), "failed flush must still join senders and release ownership")
}
