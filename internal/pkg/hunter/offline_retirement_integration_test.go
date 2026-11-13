//go:build all

package hunter

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestFiniteHunterRetirementConfirmationGatesCompletionAndRotation(t *testing.T) {
	for _, passes := range []uint32{1, 2} {
		t.Run(map[uint32]string{1: "completion", 2: "rotation"}[passes], func(t *testing.T) {
			entered, release := make(chan *data.RawPacketIdentity, 2), make(chan struct{}, 2)
			f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{passes: &passes, rawControl: func(stream grpc.ServerStream, c *data.ReliablePacketControl) error {
				if c.Receipt != nil && c.Receipt.Retired {
					entered <- proto.Clone(c.Identity).(*data.RawPacketIdentity)
					select {
					case <-release:
					case <-stream.Context().Done():
						return stream.Context().Err()
					}
				}
				return nil
			}})
			_, _, done := runFiniteHunter(t, f.hunter)
			var first *data.RawPacketIdentity
			for pass := uint32(1); pass <= passes; pass++ {
				var identity *data.RawPacketIdentity
				select {
				case identity = <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("retirement not reached")
				}
				spoolStatus := f.hunter.packetSpool.Status()
				require.True(t, spoolStatus.RetirementRequested)
				require.False(t, spoolStatus.RetirementConfirmed)
				require.Equal(t, identity.CaptureEpoch, spoolStatus.Identity.CaptureEpoch)
				require.EqualValues(t, 0, spoolStatus.PendingRecords)
				require.False(t, f.hunter.finiteCaptureCompleted.Load())
				select {
				case err := <-done:
					t.Fatalf("unconfirmed retirement completed: %v", err)
				default:
				}
				if first == nil {
					first = identity
				} else {
					require.NotEqual(t, first.CaptureEpoch, identity.CaptureEpoch)
					require.NotEqual(t, first.ProducerSessionId, identity.ProducerSessionId)
				}
				release <- struct{}{}
			}
			require.NoError(t, finiteHunterResult(t, done))
			require.EqualValues(t, 1, f.registrations.Load())
			require.True(t, f.hunter.packetSpool.Status().RetirementConfirmed)
		})
	}
}

func TestFiniteHunterRetriesLostRetirementConfirmationWithoutRegistration(t *testing.T) {
	for _, passes := range []uint32{1, 2} {
		t.Run(map[uint32]string{1: "final", 2: "before next pass"}[passes], func(t *testing.T) {
			var attempts atomic.Uint32
			var mu sync.Mutex
			var first *data.RawPacketIdentity
			f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{passes: &passes, rawControl: func(_ grpc.ServerStream, c *data.ReliablePacketControl) error {
				if c.Receipt == nil || !c.Receipt.Retired {
					return nil
				}
				mu.Lock()
				defer mu.Unlock()
				attempt := attempts.Add(1)
				if first == nil {
					first = proto.Clone(c.Identity).(*data.RawPacketIdentity)
				} else if attempt == 2 && !proto.Equal(first, c.Identity) {
					return status.Error(codes.InvalidArgument, "retirement retry changed identity")
				}
				if attempt == 1 {
					return status.Error(codes.Unavailable, "lost committed retirement confirmation")
				}
				return nil
			}})
			_, _, done := runFiniteHunter(t, f.hunter)
			require.NoError(t, finiteHunterResult(t, done))
			require.EqualValues(t, passes+1, attempts.Load())
			require.EqualValues(t, 1, f.registrations.Load())
			require.True(t, f.hunter.packetSpool.Status().RetirementConfirmed)
		})
	}
}

func TestFiniteHunterRetirementBypassesDataPauseAndDrainsFaultPrefix(t *testing.T) {
	var retirements atomic.Uint32
	f := newFiniteHunterFixture(t, true, false, nil, finiteStatusOptions{rawControl: func(_ grpc.ServerStream, c *data.ReliablePacketControl) error {
		if c.Receipt != nil && c.Receipt.Sequence > 0 {
			c.Control = &data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE}
		}
		if c.Receipt != nil && c.Receipt.Retired {
			retirements.Add(1)
		}
		return nil
	}})
	_, _, done := runFiniteHunter(t, f.hunter)
	err := finiteHunterResult(t, done)
	require.Error(t, err)
	require.NotErrorIs(t, err, context.Canceled)
	require.True(t, f.hunter.packetSpool.Status().RetirementConfirmed)
	require.EqualValues(t, 1, retirements.Load())
	require.EqualValues(t, 1, f.registrations.Load())
}

func TestFiniteHunterRestoredSealedSpoolDrainsWithoutOpeningInput(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		t.Run(map[bool]string{false: "requested", true: "confirmed"}[confirmed], func(t *testing.T) {
			var retirements atomic.Uint32
			f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{rawControl: func(_ grpc.ServerStream, c *data.ReliablePacketControl) error {
				if c.Receipt != nil && c.Receipt.Retired {
					retirements.Add(1)
				}
				return nil
			}})
			spool := f.hunter.packetSpool
			info := offlineRawPacket(t, 7)
			_, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: info.Packet.Data(), TimestampNs: info.Packet.Metadata().Timestamp.UnixNano(), CaptureLength: uint32(len(info.Packet.Data())), OriginalLength: uint32(len(info.Packet.Data())), LinkType: 1}}})
			require.NoError(t, err)
			identity := spool.Identity()
			require.NoError(t, spool.SealForRetirement(t.Context(), identity, 1))
			if confirmed {
				require.NoError(t, spool.Ack(identity.SourceID, identity.SessionID, identity.DestinationID, identity.AckScope, 1))
				require.NoError(t, spool.ConfirmRetirement(identity))
			}
			require.NoError(t, f.hunter.Close())
			// The configured input is deliberately absent. Recovery owns only retained
			// output, and neither source preflight nor a new producer may touch it.
			require.NoError(t, os.Remove(f.config.OfflineFiles[0]))
			recovered, err := New(f.config)
			require.NoError(t, err)
			f.hunter = recovered
			require.Equal(t, identity, f.hunter.packetSpool.Identity())
			_, _, done := runFiniteHunter(t, f.hunter)
			require.NoError(t, finiteHunterResult(t, done))
			require.True(t, f.hunter.packetSpool.Status().RetirementConfirmed)
			require.Equal(t, identity, f.hunter.packetSpool.Identity())
			require.Nil(t, f.hunter.reliablePacketProducer())
			require.Zero(t, f.hunter.statsCollector.GetCaptured())
			require.False(t, f.hunter.finiteCaptureCompleted.Load(), "recovered output completion does not claim a new capture")
			if confirmed {
				require.Zero(t, retirements.Load())
			} else {
				require.EqualValues(t, 1, retirements.Load())
			}
		})
	}
}

func TestFiniteHunterEmptyCaptureStillWaitsForRetirement(t *testing.T) {
	var retired atomic.Uint32
	f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{rawControl: func(_ grpc.ServerStream, c *data.ReliablePacketControl) error {
		if c.Receipt != nil && c.Receipt.Retired {
			retired.Add(1)
		}
		return nil
	}})
	require.NoError(t, os.Truncate(f.config.OfflineFiles[0], 24))
	_, _, done := runFiniteHunter(t, f.hunter)
	require.NoError(t, finiteHunterResult(t, done))
	require.Zero(t, f.hunter.packetSpool.Status().LastSequence)
	require.True(t, f.hunter.packetSpool.Status().RetirementConfirmed)
	require.EqualValues(t, 1, retired.Load())
	require.Zero(t, f.hunter.statsCollector.GetCaptured())
}

func TestFiniteHunterRequiresRetirementReadinessBeforeInputActivation(t *testing.T) {
	ready := make(chan struct{})
	var once sync.Once
	f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{rawControl: func(_ grpc.ServerStream, c *data.ReliablePacketControl) error {
		if c.SessionRetirementVersion != 0 {
			c.SessionRetirementVersion = 0
			once.Do(func() { close(ready) })
		}
		return nil
	}})
	_, cancel, done := runFiniteHunter(t, f.hunter)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("readiness not reached")
	}
	cancel()
	require.Error(t, finiteHunterResult(t, done))
	require.Zero(t, f.hunter.statsCollector.GetCaptured())
	require.Zero(t, f.hunter.packetSpool.Status().LastSequence)
	require.False(t, f.hunter.packetSpool.Status().RetirementRequested)
	require.Nil(t, f.hunter.captureManager.Completion())
}

func TestRetirementRecoveryConstructorPreservesValidationAndReleasesFailedOwner(t *testing.T) {
	f := newFiniteHunterFixture(t, false, false, nil)
	require.NoError(t, f.hunter.packetSpool.SealForRetirement(t.Context(), f.hunter.packetSpool.Identity(), 0))
	require.NoError(t, f.hunter.Close())
	require.NoError(t, os.Remove(f.config.OfflineFiles[0]))
	config := f.config
	zero := uint32(0)
	config.OfflinePasses = &zero
	_, err := New(config)
	require.ErrorContains(t, err, "positive count")
	config = f.config
	config.FilterPolicy.Mode = "invalid"
	_, err = New(config)
	require.Error(t, err)
	// The error occurred after recovery acquired the authenticated store. Its
	// exclusive lock and ownership must still be released on constructor failure.
	spoolConfig, err := f.config.Packets.SpoolConfig("edge")
	require.NoError(t, err)
	reopened, err := packetspool.OpenRetirementRecovery(spoolConfig)
	require.NoError(t, err)
	require.True(t, reopened.Status().RetirementRequested)
	require.NoError(t, reopened.Close())
}
