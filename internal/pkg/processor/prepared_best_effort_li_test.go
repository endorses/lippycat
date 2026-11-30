//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestBestEffortPreparedCaptureFinishJoinsRemoteLICallback(t *testing.T) {
	p := bestEffortCaptureTestProcessor(t, 2, false)
	p.liStorage = &liStoragePreparation{}
	identity := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	batch := bestEffortPreparedBatch(t, identity, preparedCallPacket(t, "source-only", 0, 0, 0))
	owner, err := p.beginPreparedCallCaptureForBestEffort(batch, identity)
	require.NoError(t, err)
	callbackPacket := &types.PacketDisplay{CaptureScope: owner.scope, ReplayPass: 1}
	release, err := p.admitLICaptureCallback(callbackPacket)
	require.NoError(t, err)
	t.Cleanup(release)
	waiting, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	err = owner.Finish(waiting)
	cancel()
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Len(t, p.preparedBestEffort, 1)
	release()
	require.NoError(t, owner.Finish(t.Context()))
	_, err = p.admitLICaptureCallback(callbackPacket)
	require.ErrorContains(t, err, "owner unavailable")
}
