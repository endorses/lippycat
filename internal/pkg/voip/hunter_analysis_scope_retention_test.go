//go:build hunter || all

package voip

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func TestHunterAnalysisNamespaceHasIndependentMetadataLifetime(t *testing.T) {
	for _, retire := range []string{"take", "discard", "expiry"} {
		t.Run(retire, func(t *testing.T) {
			owner := sipretention.New(0, 0)
			tracker, clock := replayClockTracker(t)
			clock.Advance(time.Unix(100, 0))
			h := &UDPPacketHandler{tracker: tracker, sipRetention: owner, bufferMgr: &BufferManager{maxAge: time.Minute, maxSize: 10}, bufferedSIP: make(map[string][]bufferedSIPAnalysis)}
			backing := strings.Repeat("unrelated", 1000) + "private-file-key"
			key := backing[len(backing)-len("private-file-key"):]
			require.True(t, h.cacheAnalysis(key, sipflow.ProcessResult{}))
			before := owner.Snapshot()
			require.True(t, h.cacheAnalysis(key, sipflow.ProcessResult{}))
			require.Equal(t, before, owner.Snapshot(), "duplicate cache entry shares independently retained namespace")
			for stored := range h.bufferedSIP {
				require.True(t, unsafe.StringData(key) != unsafe.StringData(stored))
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.GreaterOrEqual(t, owner.Snapshot().MetadataBytes, uint64(len(key)))
			if retire == "take" {
				require.Len(t, h.takeAnalyses(key), 2)
			} else if retire == "discard" {
				h.discardAnalyses(key)
			} else {
				clock.Advance(time.Unix(160, 0))
				require.Empty(t, h.takeAnalyses(key))
			}
			require.Empty(t, h.bufferedSIP)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestHunterAnalysisNamespaceRefusalPublishesNothing(t *testing.T) {
	owner := sipretention.New(0, 1)
	tracker, _ := replayClockTracker(t)
	h := &UDPPacketHandler{tracker: tracker, sipRetention: owner, bufferMgr: &BufferManager{maxAge: time.Minute, maxSize: 10}, bufferedSIP: make(map[string][]bufferedSIPAnalysis)}
	require.False(t, h.cacheAnalysis(strings.Repeat("file", 100), sipflow.ProcessResult{}))
	require.Empty(t, h.bufferedSIP)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
