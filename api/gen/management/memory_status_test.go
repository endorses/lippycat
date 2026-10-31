package management

import (
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestMemoryAvailabilityWireCompatibility(t *testing.T) {
	for _, state := range []MemoryLimitState{MemoryLimitState_MEMORY_LIMIT_UNAVAILABLE, MemoryLimitState_MEMORY_LIMIT_UNLIMITED, MemoryLimitState_MEMORY_LIMIT_FINITE, MemoryLimitState(99)} {
		want := &HunterStats{MemoryRssAvailable: true, MemoryLimitState: state}
		data, err := proto.Marshal(want)
		require.NoError(t, err)
		got := &HunterStats{}
		require.NoError(t, proto.Unmarshal(data, got))
		require.True(t, proto.Equal(want, got), "finite zero and future enum values must round trip")
	}
	// An older sender/intermediary supplies the original numeric fields without
	// the additive availability fields. It cannot establish known zero/unlimited.
	stats := &HunterStats{MemoryRssBytes: 750, MemoryLimitBytes: 1000, MemoryRssAvailable: true, MemoryLimitState: MemoryLimitState_MEMORY_LIMIT_FINITE}
	wire, err := proto.Marshal(stats)
	require.NoError(t, err)
	var legacy []byte
	for len(wire) > 0 {
		number, _, n := protowire.ConsumeField(wire)
		require.Positive(t, n)
		if number != 44 && number != 45 {
			legacy = append(legacy, wire[:n]...)
		}
		wire = wire[n:]
	}
	old := &HunterStats{}
	require.NoError(t, proto.Unmarshal(legacy, old))
	require.EqualValues(t, 750, old.MemoryRssBytes)
	require.EqualValues(t, 1000, old.MemoryLimitBytes)
	require.False(t, old.MemoryRssAvailable)
	require.Equal(t, MemoryLimitState_MEMORY_LIMIT_UNAVAILABLE, old.MemoryLimitState)
}
