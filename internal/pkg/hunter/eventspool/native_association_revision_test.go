//go:build hunter || all

package eventspool

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/stretchr/testify/require"
)

func TestNativeAssociationRevisionPreservesPendingProfileUntilDrain(t *testing.T) {
	config := eventconfig.Default()
	payload, err := json.Marshal(config.Clone())
	require.NoError(t, err)
	previousDigest := sha256.Sum256(append([]byte("network-observations-v12\x00"), payload...))
	previous := sessionPolicy("before-source-isolation", "reliable", false)
	previous.AnalysisFingerprint = "network-observations-v12:" + hex.EncodeToString(previousDigest[:])
	current := previous
	current.AnalysisFingerprint = config.Fingerprint()
	require.NotEqual(t, previous.AnalysisFingerprint, current.AnalysisFingerprint)

	dir := t.TempDir()
	spool, err := Open(Config{Directory: dir})
	require.NoError(t, err)
	require.NoError(t, spool.BindSessionPolicy(previous))
	_, err = spool.Enqueue(batch("hunter", previous.ProducerSessionID, 1, 1, 1))
	require.NoError(t, err)
	pending := spool.Batches()
	require.NoError(t, spool.Close())

	spool, err = Open(Config{Directory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.ErrorContains(t, spool.BindSessionPolicy(current), "pending records use policy")
	require.Equal(t, pending, spool.Batches(), "new interpretation cannot relabel or retire old pending records")
	saved, ok := spool.SessionPolicy()
	require.True(t, ok)
	require.Equal(t, previous, saved)
	require.NoError(t, spool.BindSessionPolicy(previous), "original profile still owns recovery")
	require.NoError(t, spool.Ack("hunter", previous.ProducerSessionID, 1))
	current.ProducerSessionID = "after-source-isolation"
	require.NoError(t, spool.BindSessionPolicy(current), "drained storage can rotate with a fresh producer session")
	require.Empty(t, spool.Batches())
}
