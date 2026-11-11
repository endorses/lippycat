package processor

import (
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestCallMetadataRetentionFollowsReplacementAndRetirement(t *testing.T) {
	p := New(DefaultConfig())
	defer p.Close()
	owner := sipretention.New(1024, 4096)
	require.NotNil(t, p.getOrCreateCall("retained"))
	first, err := owner.TryReserve(100, 100)
	require.NoError(t, err)
	require.NoError(t, p.updateCallStateRetained("retained", "INVITE", &CallMetadata{From: "alice"}, first))
	first.Release()
	require.EqualValues(t, 100, owner.Snapshot().PayloadBytes)
	second, err := owner.TryReserve(200, 100)
	require.NoError(t, err)
	require.NoError(t, p.updateCallStateRetained("retained", "INVITE", &CallMetadata{From: "bob"}, second))
	second.Release()
	require.EqualValues(t, 200, owner.Snapshot().PayloadBytes)
	p.removeCall("retained", "completed")
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestCallMetadataRetentionReleasesOnExpiryAndClose(t *testing.T) {
	for _, end := range []string{"expire", "evict", "close"} {
		t.Run(end, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.MaxCalls = 1
			cfg.CallTimeout = time.Nanosecond
			p := New(cfg)
			defer p.Close()
			owner := sipretention.New(1024, 4096)
			require.NotNil(t, p.getOrCreateCall("retained"))
			claim, err := owner.TryReserve(100, 100)
			require.NoError(t, err)
			require.NoError(t, p.updateCallStateRetained("retained", "INVITE", &CallMetadata{}, claim))
			claim.Release()
			switch end {
			case "expire":
				p.mu.Lock()
				p.calls["retained"].lastUpdated = time.Time{}
				p.mu.Unlock()
				p.cleanupExpiredCalls()
			case "evict":
				require.NotNil(t, p.getOrCreateCall("next"))
			case "close":
				p.Close()
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestParsedResultOwnershipOutlivesProcessorClose(t *testing.T) {
	cfg := DefaultConfig()
	owner := sipretention.New(1<<20, 1<<20)
	cfg.SIPRetention = owner
	p := New(cfg)
	result := p.Process(sipInvitePacket(t, "retained-result"))
	require.NotNil(t, result)
	require.True(t, result.IsVoIP)
	require.Same(t, owner, result.RetentionOwner())
	p.Close()
	require.Positive(t, owner.Snapshot().PayloadBytes, "caller still owns returned metadata after processor shutdown")
	require.Equal(t, "retained-result", result.Metadata.Sip.CallId)
	result.Release()
	result.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestSourceAdapterTransfersParsedResultOwnership(t *testing.T) {
	cfg := DefaultConfig()
	owner := sipretention.New(1<<20, 1<<20)
	cfg.SIPRetention = owner
	adapter := NewSourceAdapter(New(cfg))
	result := adapter.Process(sipInvitePacket(t, "retained-source-result"))
	require.NotNil(t, result)
	require.Same(t, owner, result.RetentionOwner())
	adapter.Close()
	require.Positive(t, owner.Snapshot().PayloadBytes)
	require.Equal(t, "retained-source-result", result.GetMetadata().Sip.CallId)
	result.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
