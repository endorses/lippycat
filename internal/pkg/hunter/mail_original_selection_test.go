//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestMailOriginalSelectionCapturedLifetimesCannotRevive(t *testing.T) {
	for _, policy := range []string{"packet IP", "empty policy"} {
		for _, boundary := range []string{"before selection", "before producer admission", "before producer sealing"} {
			t.Run(policy+"/"+boundary, func(t *testing.T) {
				h, af, info, batches := mailSelectionFixture(t)
				rule := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}
				if policy == "packet IP" {
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
				} else {
					af.SetNoFilterPolicy(NoFilterPolicyAllow)
					initializeEmptyPolicyFixture(t, af)
				}
				captured := captureMailSelection(t, h, info)
				replace := func() {
					if policy == "packet IP" {
						require.NoError(t, af.UpdateFiltersChecked(nil))
						require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
					} else {
						af.SetNoFilterPolicy(NoFilterPolicyDeny)
						af.SetNoFilterPolicy(NoFilterPolicyAllow)
						initializeEmptyPolicyFixture(t, af)
					}
				}
				if boundary == "before selection" {
					replace()
					selected, err := h.SelectMailOriginal(captured)
					require.NoError(t, err)
					require.Nil(t, selected.Forward)
					return
				}
				selected, err := h.SelectMailOriginal(captured)
				require.NoError(t, err)
				require.NotNil(t, selected.Forward)
				if boundary == "before producer admission" {
					replace()
					require.ErrorIs(t, selected.Forward(info, nil, nil), forwarding.ErrCaptureProvenance)
				} else {
					require.NoError(t, selected.Forward(info, nil, nil))
					replace()
				}
				h.packetProducer.SendBatch()
				require.Empty(t, *batches)
			})
		}
	}
}

func TestMailOriginalSelectionProducesFlowOnlyMetadataAndPacketLocalIDs(t *testing.T) {
	for _, policy := range []string{"packet IP", "empty policy"} {
		t.Run(policy, func(t *testing.T) {
			h, af, info, batches := mailSelectionFixture(t)
			if policy == "packet IP" {
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}}))
			} else {
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
				initializeEmptyPolicyFixture(t, af)
			}
			selected, err := h.SelectMailOriginal(captureMailSelection(t, h, info))
			require.NoError(t, err)
			require.NotNil(t, selected.Forward)
			supplied := &data.PacketMetadata{Info: "not an owner", Email: &data.EmailMetadata{Subject: "must not attach"}}
			require.NoError(t, selected.Forward(info, supplied, nil))
			h.packetProducer.SendBatch()
			require.Len(t, *batches, 1)
			env := (*batches)[0].Packets[0]
			decoded := &data.PacketMetadata{}
			require.NoError(t, proto.Unmarshal(env.Metadata.Payload, decoded))
			require.Nil(t, decoded.Email)
			require.Empty(t, decoded.Info)
			require.Equal(t, "SMTP", decoded.Protocol)
			require.Equal(t, info.Packet.Data(), env.Data)
			require.Empty(t, env.InheritedMatchedFilterIDs)
			if policy == "packet IP" {
				require.Equal(t, []string{"ip"}, env.DirectMatchedFilterIDs)
				require.Equal(t, []string{"ip"}, env.MatchedFilterIDs)
			} else {
				require.Empty(t, env.DirectMatchedFilterIDs)
				require.Empty(t, env.MatchedFilterIDs)
			}
			require.Equal(t, "must not attach", supplied.Email.Subject)
		})
	}
}
