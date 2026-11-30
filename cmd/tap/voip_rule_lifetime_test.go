//go:build tap || all

package tap

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

func TestTapQueuedVoIPRuleLifetimeAtConsumer(t *testing.T) {
	for _, update := range []string{"renew", "equivalent peer", "remove and re-add"} {
		t.Run(update, func(t *testing.T) {
			frames := []capture.PacketInfo{
				tapLocalSIPUDP(t, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, true, 0),
				tapLocalSIPUDP(t, tapLocalSIPMessage("remote", "call", "BYE", ""), false, 1),
				tapLocalSIPUDP(t, tapLocalSIPMessage("direct", "call", "BYE", ""), false, 2),
			}
			path := tapFileIsolationPCAP(t, frames)
			settings, err := (mediarules.Settings{}).Normalize()
			require.NoError(t, err)
			store, err := mediarules.New(settings.StoreConfig("processor", "local", []mediaadmission.DomainID{1}, nil))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			session := mediarules.Session{ProcessorID: "processor", Generation: 1}
			control, err := store.StartSession("processor", session)
			require.NoError(t, err)
			now := time.Now()
			rule := mediarules.Rule{ID: "rule", Session: session, Revision: 1, Call: mediarules.CallAssociation{CallID: "call", FromTag: "origin", ToTag: "remote", Lifetime: callregistry.Lifetime{Session: 1, Generation: 2}, SelectionRevision: 1, FilterIDs: []string{"selected", "other"}}, Scope: []mediarules.Scope{{HunterID: "local", Domain: 1}}, Endpoints: []mediarules.Endpoint{{Key: mediaadmission.EndpointKey{Domain: 1, Addr: netip.MustParseAddr("192.0.2.1"), Port: 10000}, Kind: mediarules.RTP}}, NotBefore: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
			require.NoError(t, store.ApplySnapshot(control, 1, []mediarules.Rule{rule}))
			remote := &tapMediaRules{store: store, maxCandidates: 4, hunterID: "local", domains: map[string]mediaadmission.DomainID{filepath.Base(path): 1}}
			s := source.NewLocalSource(source.LocalSourceConfig{ProtocolMode: "voip", OfflineFiles: []string{path}, BatchSize: 3, BatchBuffer: 4, BufferSize: 10, BatchTimeout: time.Hour})
			af, err := hunter.NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "direct", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "direct"}}))
			s.SetApplicationFilter(af)
			require.NoError(t, s.SetSIPRetention(voip.WithSIPRetention(*voip.DefaultConfig()).SIPRetention))
			require.NoError(t, s.SetCapturePolicies(voip.CapturePolicies{Signalling: voip.SignallingMatched, Media: voip.MediaProcessor}, remote))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Start(ctx) }()
			batch := <-s.Batches()
			require.NotNil(t, batch)
			defer batch.RunAfterProcess()
			require.Len(t, batch.Envelopes, 3)
			if update == "renew" {
				rule.Revision++
				rule.ExpiresAt = rule.ExpiresAt.Add(time.Second)
				require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{rule}, nil))
			} else if update == "equivalent peer" {
				peer := rule
				peer.ID, peer.Revision = "another", 2
				peer.Call.FilterIDs = []string{"other", "selected"}
				require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{peer}, nil))
			} else {
				require.NoError(t, store.ApplyDelta(control, 2, nil, []string{rule.ID}))
				require.NoError(t, store.ApplySnapshot(control, 3, []mediarules.Rule{rule}))
			}
			batch.RunBeforeProcess()
			if update != "remove and re-add" {
				require.Len(t, batch.Envelopes, 3)
				for _, envelope := range batch.Envelopes {
					require.ElementsMatch(t, []string{"selected", "other"}, envelope.InheritedMatchedFilterIDs)
				}
			} else {
				require.Len(t, batch.Envelopes, 1)
				require.Equal(t, frames[2].Packet.Data(), batch.Envelopes[0].Data)
				require.Equal(t, []string{"direct"}, batch.Envelopes[0].MatchedFilterIDs)
				require.Empty(t, batch.Envelopes[0].InheritedMatchedFilterIDs)
			}
			batch.RunAfterProcess()
			require.NoError(t, <-done)
		})
	}
}
