//go:build hunter || all

package email

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestMailKeyBudgetUsesRetainedScopeEncodingWithoutAllocation(t *testing.T) {
	vlan, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	scope, err := observationscope.New(observationscope.Facts{InterfaceName: "edge", CaptureEpoch: "capture", EncapsulationKnown: true, Layers: []observationscope.Layer{vlan, vlan}})
	require.NoError(t, err)
	key := MailSessionKey{Scope: scope, Flow: "tcp tuple"}
	// Two encoded VLAN facts use ten bytes, rather than two decoded tunnel-sized
	// descriptors. Exact admission must not reject this representable key.
	const expected = len("edge") + len("capture") + len("tcp tuple") + 10
	require.EqualValues(t, expected, mailKeyBytes(key))
	require.Zero(t, testing.AllocsPerRun(100, func() {
		if mailKeyBytes(key) != uint64(expected) {
			panic("mail key size changed")
		}
	}))
	refused := mailStore(t, MailBufferConfig{MaxContentBytes: expected - 1})
	require.Nil(t, refused.Open(key, time.Unix(10, 0)))
	require.EqualValues(t, 1, refused.Stats().RejectedSessions)
	accepted := mailStore(t, MailBufferConfig{MaxContentBytes: expected})
	session := accepted.Open(key, time.Unix(10, 0))
	require.NotNil(t, session)
	require.Equal(t, key, session.Key())
	accepted.End(session)
	require.Zero(t, accepted.Stats().ActiveBuffers)
}
