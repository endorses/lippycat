package admissionintegration

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestSessionSweepsPendingSDPOnBoundLiveClock(t *testing.T) {
	cfg := mediaadmission.DefaultConfig()
	cfg.PendingTTL = time.Minute
	store, err := mediaadmission.NewMetadataStore(cfg)
	require.NoError(t, err)
	session := &Session{Config: cfg, Metadata: store}
	base := time.Unix(1000000000, 0)
	at := base
	now := session.BindLiveProofClock(observationclock.NewLive(func() time.Time { return at }))
	key := mediaadmission.DialogKey{Session: 1, Generation: 1, CallID: "preselection"}
	require.NoError(t, store.ObserveDerived(key, nil, true, now()))
	// The next domain or pass retains the same clock while the store is shared.
	next := session.BindLiveProofClock(observationclock.NewLive(func() time.Time { return base.Add(24 * time.Hour) }))
	at = base.Add(cfg.PendingTTL - time.Nanosecond)
	require.Equal(t, at, next())
	session.expirePendingMetadata()
	require.Equal(t, 1, store.Stats().Dialogs)
	at = base.Add(cfg.PendingTTL)
	session.expirePendingMetadata()
	require.Zero(t, store.Stats().Dialogs)
	require.EqualValues(t, 1, store.Stats().Expired)
}
