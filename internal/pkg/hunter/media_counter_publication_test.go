//go:build all

package hunter

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	learnedpb "github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/mediarules/wire"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/peer"
)

func TestStoreCountersActualTLSApplicationAndReconnect(t *testing.T) {
	for _, generic := range []bool{false, true} {
		t.Run(fmt.Sprintf("generic-%t", generic), func(t *testing.T) {
			runtime := mediaRuleHunterFixture(t).mediaRules
			source := runtime.store.Core()
			epoch := source.Status().CounterEpoch
			require.NotEmpty(t, epoch)
			require.True(t, source.Match(core.Packet{}, 0).Overflow)
			require.ErrorIs(t, source.ApplySnapshot(core.Control{}, 1, nil), core.ErrSession)
			settings, err := (mediarules.Settings{}).Normalize()
			require.NoError(t, err)
			publisher, err := mediarules.New(settings.StoreConfig("receiver", "", nil, nil))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, publisher.Close()) })
			rule := currentMediaRule()
			control, err := publisher.StartSession("receiver", rule.Session)
			require.NoError(t, err)
			require.NoError(t, publisher.ApplySnapshot(control, 1, []mediarules.Rule{rule}))
			authorize := func(ctx context.Context, id string) error {
				remote, ok := peer.FromContext(ctx)
				if !ok || id != "edge" {
					return fmt.Errorf("untrusted source")
				}
				return verifiedMediaIssuer(remote, "edge")
			}
			legacy, err := wire.NewService(publisher, wire.Limits{MaxMessageBytes: settings.MaxMessageBytes, MaxSnapshotBytes: settings.MaxSnapshotBytes, MaxRules: settings.MaxRules}, 10, authorize)
			require.NoError(t, err)
			var service *learnedwire.Service
			if generic {
				service, err = learnedwire.NewService(publisher.Core(), learnedwire.Limits{MaxMessageBytes: settings.MaxMessageBytes, MaxSnapshotBytes: settings.MaxSnapshotBytes, MaxRules: settings.MaxRules}, 10, authorize)
				require.NoError(t, err)
			}
			var services []learnedpb.LearnedControlServiceServer
			if service != nil {
				services = append(services, service)
			}
			conn := mediaRuleTLSConnection(t, legacy, services...)
			for pass := range 2 {
				lifetime, cancel := context.WithCancel(t.Context())
				setup, stop := context.WithTimeout(lifetime, 2*time.Second)
				run, err := runtime.open(lifetime, setup, conn)
				stop()
				require.NoError(t, err)
				done := make(chan error, 1)
				go func() { done <- run() }()
				join := sync.OnceFunc(func() {
					cancel()
					select {
					case err := <-done:
						require.Error(t, err)
					case <-time.After(5 * time.Second):
						t.Error("control source failed to join")
					}
				})
				t.Cleanup(join)
				var metadata *management.DiagnosticCounterMetadata
				var candidates, stale uint64
				if generic {
					application := service.Application("edge")
					require.NotNil(t, application)
					metadata, candidates, stale = processorcount.CloneMetadata(application.DiagnosticCounters), application.CandidateOverflows, application.StaleUpdates
					require.Equal(t, rule.Session.Generation, application.Session.Generation)
					require.EqualValues(t, 1, application.ActiveBindings)
					application.DiagnosticCounters.CounterEpoch = "caller-mutated"
					require.Equal(t, epoch, service.Application("edge").DiagnosticCounters.CounterEpoch)
				} else {
					application := legacy.Application("edge")
					require.NotNil(t, application)
					metadata, candidates, stale = processorcount.CloneMetadata(application.DiagnosticCounters), application.CandidateOverflows, application.StaleUpdates
					require.Equal(t, rule.Session.Generation, application.Session.Generation)
					require.EqualValues(t, 1, application.ActiveRules)
					application.DiagnosticCounters.CounterEpoch = "caller-mutated"
					require.Equal(t, epoch, legacy.Application("edge").DiagnosticCounters.CounterEpoch)
				}
				require.True(t, processorcount.ValidMetadata(metadata))
				require.Equal(t, epoch, metadata.CounterEpoch)
				require.NotEqual(t, publisher.Status().CounterEpoch, metadata.CounterEpoch)
				require.False(t, metadata.CountersSaturated)
				require.EqualValues(t, 1, candidates)
				require.EqualValues(t, 1, stale)
				_, matched := runtime.ResolveMedia(mediaRuleTestPacket(t), "current")
				require.True(t, matched, "diagnostics cannot prevent installed authority from resolving")
				join()
				if pass == 0 {
					require.NoError(t, runtime.invalidate())
					require.False(t, runtime.ready())
				}
			}
			require.Equal(t, epoch, source.Status().CounterEpoch)
		})
	}
}
