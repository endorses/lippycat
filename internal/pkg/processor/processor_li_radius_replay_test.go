//go:build (processor || tap || all) && li

package processor

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Keep ordinary capture selected independently of interception authority.
type radiusReplayFilter struct {
	radiusPOIMatcher
	observe func()
}

func (f radiusReplayFilter) MatchRADIUSObservation(o *radius.Observation) (bool, []string, []radius.AttributionReference) {
	if f.observe != nil {
		f.observe()
	}
	return f.radiusPOIMatcher.MatchRADIUSObservation(o)
}

func (radiusReplayFilter) MatchPacket(gopacket.Packet) bool { return true }
func (radiusReplayFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return true, nil
}
func (radiusReplayFilter) MatchPacketLevelWithIDs(gopacket.Packet) (bool, []string) {
	return true, nil
}

func TestRADIUSFiniteRepeatedCaptureMDFAndRevocation(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		name := "retained-authority"
		if revoke {
			name = "revoked-between-passes"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			packets := radiusOutputFixtures(t)
			input := filepath.Join(dir, "exchange.pcap")
			f, err := os.Create(input)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(f)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkType(packets[0].LinkType)))
			firstSeen := time.Now().UTC()
			for i, packet := range packets {
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: firstSeen.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(packet.Data), Length: len(packet.Data)}, packet.Data))
			}
			require.NoError(t, f.Close())
			certDir := "../../../test/testcerts/li"
			p, err := newTestProcessor(t, Config{
				ProcessorID: "radius-repeat", ListenAddr: "127.0.0.1:0", MaxHunters: 1,
				LIEnabled: true, LIRADIUSCorrelationStateFile: filepath.Join(dir, "correlation.json"), LIRADIUSCorrelationLifetime: 60 * time.Second,
				LIDeliveryTLSCertFile: filepath.Join(certDir, "delivery-client-cert.pem"), LIDeliveryTLSKeyFile: filepath.Join(certDir, "delivery-client-key.pem"), LIDeliveryTLSCAFile: filepath.Join(certDir, "ca-cert.pem"),
				LIDeliverySendTimeout: 5 * time.Second, LIDeliveryShutdownTimeout: 10 * time.Second,
				WriteFile: filepath.Join(dir, "ordinary.pcap"), LogConfig: &StructuredLogConfig{Enabled: true, Directory: dir, Format: "json", Streams: []string{"radius"}, QueueSize: 32, EmitStage: "all"},
			})
			require.NoError(t, err)
			port, received := radiusPOIMDF(t)
			dest := &li.Destination{DID: uuid.New(), Address: "127.0.0.1", Port: port, X2Enabled: true, ProtocolType: "X2Only"}
			require.NoError(t, p.liManager.CreateDestination(dest))
			task := &li.InterceptTask{XID: uuid.New(), Targets: []li.TargetIdentity{{Type: li.TargetTypeNAI, Value: "alice@example.test"}}, DestinationIDs: []uuid.UUID{dest.DID}, DeliveryType: li.DeliveryX2Only, RADIUSScope: radius.ScopeBinding{OperatorScope: "operator", ProfileRevision: "v1"}}
			require.NoError(t, p.liManager.ActivateTask(task))
			task, err = p.liManager.GetTaskDetails(task.XID)
			require.NoError(t, err)
			fm := li.NewFilterManager(nil)
			ids, err := fm.CreateFiltersForTask(task)
			require.NoError(t, err)
			group, ok := fm.LookupRADIUSGroup(ids[0])
			require.True(t, ok)
			passes := uint32(2)
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: p.config.ProcessorID, OfflineFiles: []string{input}, OfflinePasses: &passes, BatchSize: 1, BatchBuffer: 8, BufferSize: 8, ProtocolMode: "radius", RADIUSScope: radius.CaptureScope{OperatorScope: "operator", ProfileRevision: "v1"}})
			var allocator any
			rearms := 0
			var allocatorChanged bool
			local.SetApplicationFilter(radiusReplayFilter{radiusPOIMatcher: radiusPOIMatcher{group}, observe: func() {
				if rearms != 0 {
					p.radiusLIMu.Lock()
					allocatorChanged = allocatorChanged || p.radiusLIAllocator != allocator
					p.radiusLIMu.Unlock()
				}
			}})
			require.NoError(t, local.SetReplayPassRearm(func(_ context.Context, pass uint32) error {
				if pass != 2 {
					return fmt.Errorf("unexpected replay rearm pass %d", pass)
				}
				rearms++
				p.radiusLIMu.Lock()
				allocator = p.radiusLIAllocator
				p.radiusLIMu.Unlock()
				if allocator == nil {
					return fmt.Errorf("first pass did not complete LI admission before rearm")
				}
				if revoke {
					return p.liManager.DeactivateTask(task.XID)
				}
				return nil
			}))
			p.SetPacketSource(local)
			out := p.subscriberManager.Add("radius-repeat")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			require.NoError(t, p.Start(ctx))
			require.Equal(t, 1, rearms)
			require.False(t, allocatorChanged, "the run-owned allocator and its shared limits survive pass rearm")
			assertRadiusPOIOrdinary(t, p, dir, 4)
			var observations []*radius.Observation
			for len(observations) < 4 {
				select {
				case batch, ok := <-out:
					require.True(t, ok, "ordinary capture remains available after revocation")
					for _, packet := range batch.Packets {
						o, err := grpcadapter.RADIUSFromProto(packet)
						require.NoError(t, err)
						require.NotNil(t, o)
						observations = append(observations, o)
					}
				case <-ctx.Done():
					t.Fatal("missing ordinary replay packets")
				}
			}
			require.Equal(t, observations[0].Scope.Epoch, observations[1].Scope.Epoch)
			require.Equal(t, observations[2].Scope.Epoch, observations[3].Scope.Epoch)
			require.NotEqual(t, observations[0].Scope.Epoch, observations[2].Scope.Epoch)
			for i, o := range observations {
				require.Equal(t, "radius-repeat-local", o.Scope.OriginNodeID)
				require.Equal(t, "operator", o.Scope.OperatorScope)
				require.Equal(t, "v1", o.Scope.ProfileRevision)
				require.Equal(t, observations[0].Scope.SourceID, o.Scope.SourceID)
				refs := o.Direct
				if i%2 == 1 {
					refs = o.Inherited
				}
				require.Len(t, refs, 1)
				require.Equal(t, task.XID.String(), refs[0].TaskID)
				require.Equal(t, task.ActivationGeneration, refs[0].TaskGeneration, "a new capture cannot renew task authorization")
				require.Equal(t, firstSeen, o.Association.RequestFirstSeen, "replay must retain original exchange time")
			}
			want := 4
			if revoke {
				want = 2
			}
			require.EqualValues(t, want, p.radiusLIStats.QueueAccepted)
			require.Zero(t, p.radiusLIStats.QueueErrors)
			var cins []uint64
			for i := 0; i < want; i++ {
				select {
				case product := <-received:
					require.Equal(t, task.XID, product.Header.XID)
					require.Equal(t, x2x3.PayloadFormatRADIUS, product.Header.PayloadFormat)
					require.Equal(t, observations[i].Message.Raw, product.Payload)
					cins = append(cins, product.Header.CorrelationID)
				case <-ctx.Done():
					t.Fatal("accepted RADIUS product did not drain to mTLS MDF")
				}
			}
			require.Equal(t, cins[0], cins[1])
			if !revoke {
				require.Equal(t, cins[2], cins[3])
				require.NotEqual(t, cins[0], cins[2], "separate physical exchanges must not alias CIN")
			}
			// Ordinary output contains both complete passes and no extra products.
			file, err := os.Open(p.config.WriteFile)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			for range 4 {
				_, _, err = reader.ReadPacketData()
				require.NoError(t, err)
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
