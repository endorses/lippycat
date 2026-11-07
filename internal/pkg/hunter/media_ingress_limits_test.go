//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	learnedpb "github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	mediawire "github.com/endorses/lippycat/internal/pkg/mediarules/wire"
	voiprules "github.com/endorses/lippycat/internal/pkg/voip/learnedrules"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type configuredMediaPeer struct {
	management.UnimplementedMediaControlServiceServer
	learnedpb.UnimplementedLearnedControlServiceServer
	media    []*management.MediaRuleUpdate
	learned  []*learnedpb.LearnedRuleUpdate
	onlyV1   bool
	mu       sync.Mutex
	versions []uint32
}

func (p *configuredMediaPeer) SubscribeMediaRules(req *management.MediaRuleRequest, s management.MediaControlService_SubscribeMediaRulesServer) error {
	p.mu.Lock()
	p.versions = append(p.versions, req.ProtocolVersion)
	p.mu.Unlock()
	if p.onlyV1 && req.ProtocolVersion != 1 {
		return status.Error(codes.InvalidArgument, "unsupported media-rule subscription")
	}
	for _, update := range p.media {
		if err := s.Send(update); err != nil {
			return err
		}
	}
	<-s.Context().Done()
	return s.Context().Err()
}
func (p *configuredMediaPeer) SubscribeLearnedRules(_ *learnedpb.LearnedRuleRequest, s learnedpb.LearnedControlService_SubscribeLearnedRulesServer) error {
	if len(p.learned) == 0 {
		return status.Error(codes.Unimplemented, "legacy only")
	}
	for _, update := range p.learned {
		if err := s.Send(update); err != nil {
			return err
		}
	}
	<-s.Context().Done()
	return s.Context().Err()
}
func (*configuredMediaPeer) ReportMediaRuleStatus(context.Context, *management.MediaRuleApplication) (*management.MediaRuleReceipt, error) {
	return &management.MediaRuleReceipt{Accepted: true}, nil
}
func (*configuredMediaPeer) ReportLearnedRuleStatus(context.Context, *learnedpb.LearnedRuleApplication) (*learnedpb.LearnedRuleReceipt, error) {
	return &learnedpb.LearnedRuleReceipt{Accepted: true}, nil
}

func configuredMediaConnection(t *testing.T, p *configuredMediaPeer) *grpc.ClientConn {
	t.Helper()
	pair, _, _, roots := rawIntegrationCertificate(t)
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterMediaControlServiceServer(server, p)
	learnedpb.RegisterLearnedControlServiceServer(server, p)
	exited := make(chan error, 1)
	go func() { exited <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-exited) })
	// Deliberately stock defaults: the actual hunter subscription must install
	// its own configured codec, including the legacy retry, per RPC.
	conn, err := grpc.NewClient("passthrough:///configured-media", grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: roots, ServerName: "receiver"})), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}

func configuredMediaOwner(t *testing.T, messageBytes int) *hunterMediaRules {
	t.Helper()
	h := &Hunter{config: Config{HunterID: "edge", VoIPMode: true, VoIPMediaPolicy: "processor", MediaRules: mediarules.Settings{ProcessorID: "receiver", MaxRules: 1, MaxMessageBytes: messageBytes, MaxSnapshotBytes: 8192}, TLSEnabled: true, TLSCertFile: "certificate", TLSKeyFile: "key"}}
	require.NoError(t, h.configureMediaRules())
	t.Cleanup(func() { require.NoError(t, h.mediaRules.store.Close()) })
	return h.mediaRules
}

func TestConfiguredHunterMediaStreamsRejectBeforeReceiverMutation(t *testing.T) {
	for _, protocol := range []string{"media", "learned", "fallback_v1"} {
		for _, scenario := range []string{"rules", "removals", "bytes", "exact_boundary", "snapshot_chunks", "snapshot_cumulative", "missing_begin"} {
			t.Run(protocol+"/"+scenario, func(t *testing.T) {
				rule := currentMediaRule()
				media := &management.MediaRuleUpdate{ProtocolVersion: 1, Session: mediawire.EncodeSession(rule.Session), Revision: 1, SnapshotBegin: true, SnapshotEnd: true, Rules: []*management.MediaRule{mediawire.EncodeRule(rule)}}
				learned := &learnedpb.LearnedRuleUpdate{ProtocolVersion: 1, Session: learnedwire.EncodeSession(rule.Session), Revision: 1, SnapshotBegin: true, SnapshotEnd: true, Bindings: []*learnedpb.LearnedBinding{learnedwire.EncodeBinding(voiprules.ToBinding(rule))}, Capabilities: []*learnedpb.LearnedCapability{learnedCapabilities(voiprules.Adapter())}, SubscriptionId: "subscription"}
				peer := &configuredMediaPeer{onlyV1: protocol == "fallback_v1"}
				maxBytes := 2048
				if scenario == "exact_boundary" || scenario == "bytes" {
					if protocol == "learned" {
						maxBytes = proto.Size(learned)
					} else {
						maxBytes = proto.Size(media)
					}
					if scenario == "bytes" {
						maxBytes--
					}
				}
				switch scenario {
				case "rules":
					media.Rules = append(media.Rules, proto.Clone(media.Rules[0]).(*management.MediaRule))
					learned.Bindings = append(learned.Bindings, proto.Clone(learned.Bindings[0]).(*learnedpb.LearnedBinding))
				case "removals":
					media.Rules = nil
					learned.Bindings = nil
					media.RemovedIds = []string{"one", "two"}
					learned.RemovedIds = []string{"one", "two"}
				case "missing_begin":
					media.SnapshotBegin = false
					learned.SnapshotBegin = false
				}
				if protocol == "learned" {
					peer.learned = []*learnedpb.LearnedRuleUpdate{learned}
				} else {
					peer.media = []*management.MediaRuleUpdate{media}
				}
				if scenario == "snapshot_chunks" || scenario == "snapshot_cumulative" {
					endMedia := proto.Clone(media).(*management.MediaRuleUpdate)
					endMedia.SnapshotBegin = false
					endLearned := proto.Clone(learned).(*learnedpb.LearnedRuleUpdate)
					endLearned.SnapshotBegin = false
					media.SnapshotEnd = false
					learned.SnapshotEnd = false
					if scenario == "snapshot_chunks" {
						endMedia.Rules = nil
						endLearned.Bindings = nil
					}
					if protocol == "learned" {
						peer.learned = append(peer.learned, endLearned)
					} else {
						peer.media = append(peer.media, endMedia)
					}
				}
				require.GreaterOrEqual(t, maxBytes, 128, "fixture respects real settings normalization")
				owner := configuredMediaOwner(t, maxBytes)
				conn := configuredMediaConnection(t, peer)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				before := owner.store.Status()
				var run func() error
				var err error
				switch protocol {
				case "media":
					run, err = owner.openLegacy(ctx, ctx, conn)
				case "learned":
					run, err = owner.open(ctx, ctx, conn)
				default:
					run, err = owner.open(ctx, ctx, conn)
				}
				success := scenario == "exact_boundary" || scenario == "snapshot_chunks"
				if success {
					require.NoError(t, err)
					require.NotNil(t, run)
					require.True(t, owner.store.Status().Ready)
					require.Len(t, owner.store.ActiveRules(), 1)
				} else {
					require.Error(t, err)
					require.Nil(t, run)
					require.False(t, owner.store.Status().Ready)
					require.Empty(t, owner.store.ActiveRules())
					if scenario == "rules" || scenario == "removals" {
						require.Equal(t, codes.Internal, status.Code(err), "raw codec must reject before the staged receiver's semantic checks")
						require.Equal(t, before, owner.store.Status())
					}
					if scenario == "bytes" {
						require.Equal(t, codes.ResourceExhausted, status.Code(err))
						require.Equal(t, before, owner.store.Status())
					}
				}
				peer.mu.Lock()
				versions := append([]uint32(nil), peer.versions...)
				peer.mu.Unlock()
				switch protocol {
				case "fallback_v1":
					require.Equal(t, []uint32{2, 1}, versions, "only an explicit unsupported-version response permits the single v1 fallback")
				case "media":
					require.Equal(t, []uint32{2}, versions, "configured count/byte refusals must never trigger downgrade")
				case "learned":
					require.Empty(t, versions, "generic count/byte refusal cannot open a legacy subscription")
				}
				if !success {
					require.Nil(t, owner.receiver)
					require.Nil(t, owner.genericReceiver)
				}

				cancel()
			})
		}
	}
}
