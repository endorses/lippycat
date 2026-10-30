//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/stretchr/testify/require"
)

type applicationContinuityProcessor struct{ qualified bool }

func (p applicationContinuityProcessor) ProcessPacket(capture.PacketInfo) bool { return false }
func (p applicationContinuityProcessor) PreservesSelectionLifetimes() bool     { return p.qualified }

func TestApplicationPolicyContinuityRequiresQualifiedExclusivePacketOwner(t *testing.T) {
	for _, tt := range []struct {
		name, mode                          string
		qualified, learned, radius, wantHot bool
	}{
		{name: "qualified_packet_owner", qualified: true, wantHot: true},
		{name: "unqualified_packet_owner"},
		{name: "event_owner", mode: "events", qualified: true},
		{name: "parallel_learned_owner", qualified: true, learned: true},
		{name: "parallel_radius_owner", qualified: true, radius: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := &Hunter{config: Config{ForwardMode: tt.mode}, packetProcessor: applicationContinuityProcessor{tt.qualified}}
			h.config.RADIUSOnly = tt.radius
			if tt.learned {
				h.config.LearnedRuntime = &core.Runtime{}
			}
			hot, restart, replay := 0, 0, 0
			require.NoError(t, h.ApplyApplicationPolicyChange(func() error { hot++; return nil }, func() error { restart++; return nil }, func() error { replay++; return nil }))
			if tt.wantHot {
				require.Equal(t, 1, hot)
				require.Zero(t, restart)
			} else {
				require.Zero(t, hot)
				require.Equal(t, 1, restart)
			}
			require.Zero(t, replay, "an inactive event session cannot release historical replay")
		})
	}
}
