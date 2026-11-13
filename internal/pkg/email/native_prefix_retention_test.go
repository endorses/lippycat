//go:build hunter || all

package email

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestMailOriginalCheckedNativePrefixSharesExistingReservation(t *testing.T) {
	info := originalIdentityFixture(t)
	baseline, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	layer, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	info.NativeEncapsulationScope, err = observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
	require.NoError(t, err)
	full, ok := mailOriginalMetadataSize(info)
	require.True(t, ok)
	require.Equal(t, baseline+uint64(info.NativeEncapsulationScope.RetainedTextBytes()), full)
	key := MailSessionKey{Flow: "prefix"}
	queue := mailQueueBytes(t, 1)
	limit := mailSessionBytes(key) + full + uint64(len(info.Packet.Data())+queue)
	for _, short := range []uint64{0, 1} {
		store := mailStore(t, MailBufferConfig{MaxSessionBytes: limit - short, MaxBytes: limit - short, MaxContentBytes: queue})
		session := store.Open(key, time.Unix(10, 0))
		require.Equal(t, short == 0, store.Buffer(session, info, time.Unix(10, 0)))
		store.End(session)
		require.Zero(t, store.Stats().RetainedBytes)
	}
}
