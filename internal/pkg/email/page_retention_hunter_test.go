//go:build hunter || all

package email

import (
	"context"
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func TestHunterMailPagesShareAggregateAndPinCanonicalKey(t *testing.T) {
	keys := []MailSessionKey{{Flow: "first"}, {Flow: "other"}}
	page := uint64(reassembly.PageRetentionBytes(1))
	limit := mailSessionBytes(keys[0]) + mailSessionBytes(keys[1]) + 3*page + hunterMailPageContextBytes
	store := mailStore(t, MailBufferConfig{MaxBytes: limit, MaxSessionBytes: limit})
	first, other := store.Open(keys[0], mailStorePacket("").Packet.Metadata().Timestamp), store.Open(keys[1], mailStorePacket("").Packet.Metadata().Timestamp)
	require.NotNil(t, first)
	require.NotNil(t, other)
	ac, second := &hunterMailContext{}, &hunterMailContext{}
	ac.useSessionKey(first)
	second.useSessionKey(other)
	require.False(t, store.ReservePages(math.MaxInt, ac))
	require.True(t, store.ReservePages(2, ac))
	require.True(t, store.ReservePages(1, ac))
	require.Equal(t, limit, store.Stats().RetainedBytes)
	require.False(t, store.ReservePages(1, second))
	store.End(first)
	require.Equal(t, 2, store.Stats().ActiveBuffers)
	store.ReleasePages(1, ac)
	require.Equal(t, 2*page+hunterMailPageContextBytes, store.Stats().RetainedReassemblyBytes)
	store.Close()
	require.Equal(t, 1, store.Stats().ActiveBuffers, "closed store cannot discard source backing still held by pages")
	store.ReleasePages(2, ac)
	store.ReleasePages(2, ac)
	require.Zero(t, store.Stats().RetainedBytes)
	require.Zero(t, store.Stats().RetainedMetadataBytes)
	require.Zero(t, store.Stats().RetainedReassemblyBytes)
	require.Zero(t, store.Stats().ActiveBuffers)
}

func TestHunterMailOutOfOrderPagesUseConfiguredSharedBytes(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		for _, terminal := range []string{"delivery", "finish", "conflict"} {
			t.Run(protocol+"/"+terminal, func(t *testing.T) {
				p, clock := processorMail(t, MailBufferConfig{MaxBytes: 256 << 10, MaxSessionBytes: 256 << 10}, false, &processorMailForwarder{})
				p.factory.protocolPorts = map[uint16]string{25: protocol}
				scope := mailScope(t, "page-owner")
				command, prefix := "NOOP\r\n", 2
				if protocol == "imap" {
					command, prefix = "a1 NOOP\r\n", 4
				}
				p.ProcessPacket(processorMailPacket(t, scope, 100, true, command[:1], clock.Now()))
				// The command remains behind a gap until its prefix arrives.
				suffix := command[prefix:]
				p.ProcessPacket(processorMailPacket(t, scope, 101+uint32(prefix), false, suffix, clock.Now()))
				require.Equal(t, 1, p.GetBufferStats().RetainedReassemblyPages, "%+v", p.GetBufferStats())
				require.Equal(t, uint64(reassembly.PageRetentionBytes(1))+hunterMailPageContextBytes, p.GetBufferStats().RetainedReassemblyBytes)
				switch terminal {
				case "delivery":
					p.ProcessPacket(processorMailPacket(t, scope, 102, false, command[1:prefix], clock.Now()))
				case "conflict":
					p.ProcessPacket(processorMailPacket(t, scope, 101+uint32(prefix), false, "xx", clock.Now()))
				}
				require.NoError(t, p.FinishCapture(context.Background()))
				p.Close()
				require.Zero(t, p.GetBufferStats().RetainedReassemblyPages)
				require.Zero(t, p.GetBufferStats().RetainedReassemblyBytes)
				require.Zero(t, p.GetBufferStats().RetainedBytes)
			})
		}
	}
}
