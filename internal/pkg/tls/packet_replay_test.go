//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTLSPacketOwnerFinalReplayObservationExpiresBeforeEOF(t *testing.T) {
	p, _, feed := newTLSPacketOwner(t)
	at := time.Unix(100, 0)
	frame := clientHelloFixture(t)
	feed(nativeTLSPacket(t, false, 100, true, nil, at))
	feed(nativeTLSPacket(t, false, 101, false, frame[:len(frame)/2], at))
	require.Empty(t, p.Stats().FirstFailure)
	require.NoError(t, p.RecordFinalReplayObservation(at.Add(p.cfg.MaxAge)))
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Equal(t, "expired", p.Stats().FirstFailure, "final source high-water must be applied even if no selected packet advanced it")
	require.Zero(t, p.Stats().RetainedBytes)
	require.Zero(t, p.Stats().ActiveSessions)
}
