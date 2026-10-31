//go:build (hunter || all) && li

package hunter

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// SMTP has no supported LI target/encoder today. This fixture deliberately maps
// native email selectors onto IDs of synthetic SIP tasks to test only the flat
// ID-to-task lookup boundary. It does not assert SMTP task activation or delivery
// support, and never manufactures SIP metadata for an SMTP original.
func TestMailNativeSharedOriginalsDoNotUnionIndividualLITaskClaims(t *testing.T) {
	for _, ownerCount := range []int{2, 3} {
		for _, common := range []bool{false, true} {
			t.Run(fmt.Sprintf("owners=%d/common=%t", ownerCount, common), func(t *testing.T) {
				manager := li.NewManager(li.ManagerConfig{Enabled: true}, nil)
				t.Cleanup(manager.Stop)
				destination := uuid.New()
				require.NoError(t, manager.CreateDestination(&li.Destination{DID: destination, Address: "mdf.invalid", Port: 8443, X2Enabled: true}))
				var filters []*management.Filter
				addSelector := func(name, subject string) uuid.UUID {
					xid := uuid.New()
					require.NoError(t, manager.ActivateTask(&li.InterceptTask{
						XID: xid, Targets: []li.TargetIdentity{{Type: li.TargetTypeSIPURI, Value: "sip:synthetic-" + name + "@example.invalid"}},
						DestinationIDs: []uuid.UUID{destination}, DeliveryType: li.DeliveryX2Only,
					}))
					filters = append(filters, &management.Filter{Id: "li-" + xid.String() + "-0", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: subject, Enabled: true})
					return xid
				}
				subjects := make([]string, ownerCount)
				owners := make([]uuid.UUID, ownerCount)
				for i := range subjects {
					subjects[i] = fmt.Sprintf("selected-%d", i)
					owners[i] = addSelector(fmt.Sprintf("owner-%d", i), subjects[i])
				}
				var commonXID uuid.UUID
				if common {
					commonXID = addSelector("common", "selected-*")
				}
				originals, shared := nativeSharedMailOriginals(t, subjects)
				harness := newNativeSharedMailHarness(t, filters, nil)
				harness.feed(t, originals)
				seen := assertNativeSharedOriginalFacts(t, originals, harness.finish(t))
				var routed []uuid.UUID
				var current *pipeline.PacketEnvelope
				manager.SetPacketProcessor(func(task *li.InterceptTask, packet *types.PacketDisplay) {
					require.Equal(t, current.Data, packet.RawData)
					require.Nil(t, packet.VoIPData, "an SMTP task-lookup fixture must not invent SIP authority")
					routed = append(routed, task.XID)
				})
				route := func(sequence uint64, expected []uuid.UUID) {
					envelope := seen[sequence]
					require.NotNil(t, envelope)
					metadata := &data.PacketMetadata{}
					require.NoError(t, proto.Unmarshal(envelope.Metadata.Payload, metadata))
					if shared[sequence] {
						require.Nil(t, metadata.Email, "a shared original has no singular message label")
					}
					require.Empty(t, envelope.DirectMatchedFilterIDs)
					expectedIDs := make([]string, 0, len(expected))
					for _, xid := range expected {
						expectedIDs = append(expectedIDs, "li-"+xid.String()+"-0")
					}
					require.ElementsMatch(t, expectedIDs, envelope.InheritedMatchedFilterIDs)
					require.ElementsMatch(t, expectedIDs, envelope.MatchedFilterIDs, "the compatibility union must preserve the same whole-original claims")
					current, routed = envelope, nil
					manager.ProcessPacketWithProvenance(&types.PacketDisplay{RawData: envelope.Data, Protocol: metadata.Protocol, Timestamp: envelope.CaptureTime}, li.PacketFilterProvenance{
						DirectFilterIDs: envelope.DirectMatchedFilterIDs, InheritedFilterIDs: envelope.InheritedMatchedFilterIDs,
					})
					require.ElementsMatch(t, expected, routed, "original %d must not grant another owner's task authority", sequence)
				}
				var sharedTasks []uuid.UUID
				if common {
					sharedTasks = []uuid.UUID{commonXID}
				}
				for sequence := range shared {
					route(sequence, sharedTasks)
				}
				firstTasks := []uuid.UUID{owners[0]}
				lastTasks := []uuid.UUID{owners[ownerCount-1]}
				if common {
					firstTasks = append(firstTasks, commonXID)
					lastTasks = append(lastTasks, commonXID)
				}
				route(3, firstTasks)
				route(uint64(5+2*(ownerCount-1)), lastTasks)
			})
		}
	}
}
