package smsflow

import (
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestMultipartOutputCustodyAndPublicationFence(t *testing.T) {
	owner := sipretention.New(8<<20, 8<<20)
	controller := boundController(t, Config{Keywords: []string{"hello"}}, owner)
	rec := &recorder{}
	var published []*MultipartGroup
	var publication uint64
	mix := false
	for _, part := range []uint8{1, 2} {
		entry := rec.entry(string('a'+rune(part)), request(string('a'+rune(part)), 1, partMessage(part, map[uint8]string{1: "hel", 2: "lo"}[part])))
		entry.MultipartOutput = &MultipartOutput{
			Proof: func() (func() bool, *sipretention.Lease, error) {
				l, err := owner.TryReserve(1, 1)
				return func() bool {
					if mix {
						publication++
						mix = false
					}
					return true
				}, l, err
			},
			Bind:       func(g *MultipartGroup) { published = append(published, g) },
			BeginCheck: func() func() bool { start := publication; return func() bool { return publication == start } },
		}
		process(t, controller, entry)
	}
	require.Len(t, published, 2)
	g := published[0]
	require.Same(t, g, published[1])
	require.True(t, g.Current())
	require.True(t, g.Retain())
	before := owner.Snapshot()
	block, err := owner.TryReserve(0, before.MetadataLimit-before.MetadataBytes-sipretention.ClaimMetadataBytes-sipretention.LeaseMetadataBytes)
	require.NoError(t, err)
	require.False(t, g.Retain(), "a new simultaneous custody reference needs its own allowance")
	block.Release()
	controller.Drain()
	for _, group := range published {
		group.Release()
	}
	require.True(t, g.Current())
	mix = true
	require.False(t, g.Current(), "two individually current predicates under different publications cannot establish one assembly")
	require.False(t, g.Retain())
	require.False(t, g.Current())
	g.Release()
	require.False(t, g.Retain())
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestMultipartOutputFailedProofRollsBackBeforeBinding(t *testing.T) {
	owner := sipretention.New(8<<20, 8<<20)
	controller := boundController(t, Config{Keywords: []string{"hello"}}, owner)
	rec := &recorder{}
	prepared := 0
	for _, part := range []uint8{1, 2} {
		entry := rec.entry(string('a'+rune(part)), request(string('a'+rune(part)), 1, partMessage(part, map[uint8]string{1: "hel", 2: "lo"}[part])))
		entry.MultipartOutput = &MultipartOutput{
			Proof: func() (func() bool, *sipretention.Lease, error) {
				prepared++
				if prepared == 2 {
					return nil, nil, sipretention.ErrTooLarge
				}
				l, err := owner.TryReserve(10, 20)
				return nil, l, err
			},
			Bind: func(*MultipartGroup) { t.Fatal("partially funded group reached a consumer") },
		}
		ok, err := controller.Process(entry)
		require.False(t, ok)
		if part == 2 {
			require.ErrorIs(t, err, sipretention.ErrTooLarge)
		} else {
			require.NoError(t, err)
		}
	}
	require.Len(t, rec.discarded, 2)
	controller.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
