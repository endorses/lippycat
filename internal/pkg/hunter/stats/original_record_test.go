//go:build hunter || all

package stats

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOriginalRecordCounterAccumulatesAcrossReaderOwnersAndReports(t *testing.T) {
	collector := New()
	for generation := range 2 {
		var readers sync.WaitGroup
		for range 3 {
			readers.Add(1)
			go func() {
				defer readers.Done()
				for range 17 {
					collector.IncrementCaptured()
				}
			}()
		}
		readers.Wait()
		want := uint64((generation + 1) * 3 * 17)
		require.Equal(t, want, collector.GetCaptured())
		require.Equal(t, want, collector.ToProto(0).PacketsCaptured)
		require.Equal(t, want, collector.ToProto(3).PacketsCaptured, "reporting and filter snapshots do not reset capture ownership")
	}
}
