//go:build processor || tap || all

package processor

import (
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
)

func TestEventIngressDestinationPersistsWithoutRelabelOrDowngrade(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0750))
	policy := EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"}
	ingress, err := newEventIngress(policy)
	require.NoError(t, err)
	// The binding shares the existing exclusive receiver ownership boundary.
	_, err = newEventIngress(policy)
	require.Error(t, err)
	require.NoError(t, ingress.wal.close())
	original, err := os.ReadFile(filepath.Join(dir, eventDestinationFile))
	require.NoError(t, err)
	for _, id := range []string{"other", ""} {
		other := policy
		other.DestinationID = id
		_, err = newEventIngress(other)
		require.ErrorContains(t, err, "destination mismatch")
		current, e := os.ReadFile(filepath.Join(dir, eventDestinationFile))
		require.NoError(t, e)
		require.Equal(t, original, current)
	}
	reopened, err := newEventIngress(policy)
	require.NoError(t, err)
	require.NoError(t, reopened.wal.close())
}
func TestEventIngressDestinationRefusesLegacyHistoricalCustody(t *testing.T) {
	for _, history := range []string{"raw", "checkpoint", "loss"} {
		t.Run(history, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0750))
			legacy, err := newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir})
			require.NoError(t, err)
			switch history {
			case "raw":
				require.NoError(t, legacy.wal.append(ingressBatch(t, 1, 1)))
			case "checkpoint":
				require.NoError(t, legacy.wal.checkpoint(map[ingressSessionKey]ingressSession{ingressKey("source", "session"): {batch: 1, event: 1}}))
			case "loss":
				require.NoError(t, legacy.wal.requireSparseStorageVersion())
				require.NoError(t, legacy.wal.checkpoint(map[ingressSessionKey]ingressSession{ingressKey("source", "loss-session"): {batch: 1}}))
			}
			require.NoError(t, legacy.wal.close())
			_, err = newEventIngress(EventIngressPolicy{Profile: "reliable", WALDirectory: dir, DestinationID: "receiver"})
			require.ErrorContains(t, err, "legacy event ingress WAL")
			_, err = os.Stat(filepath.Join(dir, eventDestinationFile))
			require.True(t, os.IsNotExist(err))
		})
	}
}
func TestEventIngressDestinationMetadataIsClosed(t *testing.T) {
	for _, encoded := range []string{`{"version":1,"version":1,"destination_id":"receiver"}`, `{"version":2,"destination_id":"receiver"}`, `{"version":1,"destination_id":"receiver","extra":1}`, `{"version":1,"destination_id":"receiver"}{}`, `{"version":1,"destination_id":""}`} {
		_, err := decodeIngressDestination([]byte(encoded))
		require.Error(t, err)
	}
}
