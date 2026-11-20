//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type destinationStoreFile struct {
	Mode os.FileMode
	Data []byte
}

func snapshotDestinationStore(t *testing.T, directory string) map[string]destinationStoreFile {
	t.Helper()
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	files := make(map[string]destinationStoreFile, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		require.NoError(t, err)
		require.True(t, info.Mode().IsRegular(), "unexpected fixture object %s", entry.Name())
		payload, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		require.NoError(t, err)
		files[entry.Name()] = destinationStoreFile{Mode: info.Mode(), Data: payload}
	}
	return files
}

func TestRawDestinationRecoveryRefusesRebindingBeforeStartupEffects(t *testing.T) {
	for _, mutation := range []string{"destination", "source", "receipt scope"} {
		for _, mode := range []destinationaccess.Mode{"", destinationaccess.Enabled, destinationaccess.Blocked} {
			t.Run(mutation+"/"+string(mode), func(t *testing.T) {
				config, listener, identity := rawDestinationStartupConfig(t, destinationaccess.Intent{}, time.Hour)
				require.NoError(t, listener.Close())
				spoolConfig, err := config.Packets.SpoolConfig(config.HunterID)
				require.NoError(t, err)
				before := snapshotDestinationStore(t, spoolConfig.Directory)
				changed := config
				changed.PacketDestinationAccess = destinationaccess.Intent{Mode: mode, Explicit: mode != ""}
				switch mutation {
				case "destination":
					changed.Packets.DestinationID = "unrelated-destination"
				case "source":
					changed.HunterID = "unrelated-source"
				case "receipt scope":
					changed.Packets.AckScope = packetspool.Central
				}
				var captures atomic.Int32
				changed.CaptureInterfaces = func() []pcaptypes.PcapInterface { captures.Add(1); return nil }
				h, err := New(changed)
				if h != nil {
					require.NoError(t, h.Close())
				}
				require.Nil(t, h)
				require.ErrorIs(t, err, packetspool.ErrIdentity)
				require.Zero(t, captures.Load())
				require.Equal(t, before, snapshotDestinationStore(t, spoolConfig.Directory), "explicit access intent cannot rebind retained custody")
				reopened, err := packetspool.Open(spoolConfig)
				require.NoError(t, err, "refused constructor must release exclusive ownership")
				defer func() { require.NoError(t, reopened.Close()) }()
				require.Equal(t, identity, reopened.Identity())
				require.EqualValues(t, 1, reopened.Status().LastSequence)
				require.Equal(t, 1, reopened.Status().PendingRecords)
				require.Equal(t, destinationaccess.Blocked, reopened.Status().DestinationAccess.Mode)
			})
		}
	}
}

func TestEventDestinationRecoveryRefusesRebindingBeforeRecoveryCleanup(t *testing.T) {
	for _, mutation := range []string{"destination", "authority pin"} {
		for _, mode := range []destinationaccess.Mode{"", destinationaccess.Enabled, destinationaccess.Blocked} {
			t.Run(mutation+"/"+string(mode), func(t *testing.T) {
				config := eventFixtureConfig(t, Config{HunterID: "recovery-edge", ProcessorAddr: "127.0.0.1:1", ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: filepath.Join(t.TempDir(), "events")})
				old, err := New(config)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, old.Close()) })
				old.ctx, old.cancel = context.WithCancel(context.Background())
				t.Cleanup(old.cancel)
				require.NoError(t, old.initializeEventForwarding())
				t.Cleanup(func() { closeDNSEventPipeline(t, old) })
				original := retainHunterAccessEvent(t, old)
				require.NoError(t, old.eventSpool.BlockDestination(destinationaccess.ReasonOperatorBlock))
				policy, present := old.eventSpool.SessionPolicy()
				require.True(t, present)
				blocked := old.eventSpool.Status().DestinationAccess
				old.cancel()
				closeDNSEventPipeline(t, old)
				// Normal recovery collects this artifact. A foreign binding must
				// refuse before removing any recovery evidence.
				require.NoError(t, os.WriteFile(filepath.Join(config.EventSpoolDir, ".manifest-preserve"), []byte("preserve until original authority recovers"), 0600))
				before := snapshotDestinationStore(t, config.EventSpoolDir)
				changed := config
				changed.EventDestinationAccess = destinationaccess.Intent{Mode: mode, Explicit: mode != ""}
				if mutation == "destination" {
					changed.EventDestination.DestinationID = "unrelated-destination"
				} else {
					changed.EventDestination.AuthoritySPKIFingerprint = strings.Repeat("ab", 32)
					require.NotEqual(t, config.EventDestination.AuthoritySPKIFingerprint, changed.EventDestination.AuthoritySPKIFingerprint)
				}
				var captures atomic.Int32
				changed.CaptureInterfaces = func() []pcaptypes.PcapInterface { captures.Add(1); return nil }
				h, err := New(changed)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, h.Close()) })
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				err = h.Start(ctx)
				require.ErrorIs(t, err, eventspool.ErrDestinationBinding)
				require.Zero(t, captures.Load())
				require.Nil(t, h.eventSpool)
				require.Equal(t, before, snapshotDestinationStore(t, config.EventSpoolDir))
				reopened, err := eventspool.Open(eventspool.Config{Directory: config.EventSpoolDir, DestinationID: config.EventDestination.DestinationID, AuthoritySPKIFingerprint: config.EventDestination.AuthoritySPKIFingerprint})
				require.NoError(t, err, "refused startup must release exclusive ownership")
				defer func() { require.NoError(t, reopened.Close()) }()
				saved, present := reopened.SessionPolicy()
				require.True(t, present)
				require.Equal(t, policy, saved)
				require.Equal(t, blocked, reopened.Status().DestinationAccess)
				require.Len(t, reopened.Batches(), 1)
				require.True(t, proto.Equal(original, reopened.Batches()[0]))
				require.NoFileExists(t, filepath.Join(config.EventSpoolDir, ".manifest-preserve"), "only the original binding may run recovery cleanup")
			})
		}
	}
}
