//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type tapPolicyBlockingFilter struct {
	entered, release chan struct{}
	once             sync.Once
}

func (f *tapPolicyBlockingFilter) MatchPacket(gopacket.Packet) bool {
	f.once.Do(func() { close(f.entered) })
	<-f.release
	return true
}

func (f *tapPolicyBlockingFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	return f.MatchPacket(packet), []string{"policy"}
}
func tapPolicyInvite(id string) []byte {
	return []byte("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: " + id + "\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
}

func TestTapPolicyOwnerJoinsBlockedParserBeforeReplacement(t *testing.T) {
	filter := &tapPolicyBlockingFilter{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(filter.release) }) })
	cfg := voipprocessor.DefaultConfig()
	cfg.ApplicationFilter = filter
	routing, err := newTapVoIPRouting(cfg, *voip.GetConfig(), 1, nil, time.Millisecond, []string{"capture"})
	require.NoError(t, err)
	t.Cleanup(routing.Close)
	routing.Start(t.Context())
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, tapPolicyInvite("blocked-owner"), time.Unix(100, 0))))
	select {
	case <-filter.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("parser did not enter filter")
	}
	done := make(chan error, 1)
	go func() { done <- routing.QuiescePolicy(t.Context()) }()
	select {
	case err := <-done:
		t.Fatalf("boundary passed a running old parser: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	release.Do(func() { close(filter.release) })
	require.NoError(t, <-done)
	oldCount := len(routing.children[0].ActiveCalls())
	// A late direct callback cannot reopen the canceled handler's orchestration.
	require.False(t, routing.handlers[0].HandleSIPMessage(tapPolicyInvite("late-owner"), "late-owner", "192.0.2.1:5060", "192.0.2.2:5060", gopacket.Flow{}, gopacket.Flow{}))
	require.Len(t, routing.children[0].ActiveCalls(), oldCount)
	require.NoError(t, routing.ResumePolicy(t.Context()))
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, tapPolicyInvite("new-owner"), time.Unix(101, 0))))
	require.NoError(t, routing.FinishCapture(t.Context()))
	found := false
	for in := range routing.injection {
		if in.Metadata.GetSip().GetCallId() == "new-owner" {
			found = true
		}
		if in.AfterProcess != nil {
			in.AfterProcess()
		}
	}
	require.True(t, found, "replacement must retain working TCP analysis")
}

func TestTapPolicyOwnerDiscardsPartialFramingButRetainsCallLifetime(t *testing.T) {
	routing := finiteTestRouting(t)
	full := tapPolicyInvite("surviving-call")
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, full, time.Unix(100, 0))))
	select {
	case in := <-routing.injection:
		require.Equal(t, "surviving-call", in.Metadata.GetSip().GetCallId())
	case <-time.After(5 * time.Second):
		t.Fatal("complete call did not reach output")
	}
	calls := routing.children[0].ActiveCalls()
	require.Len(t, calls, 1)
	partial := tapPolicyInvite("discarded-partial")
	cut := strings.Index(string(partial), "Call-ID:") + 4
	seq := uint32(1 + len(full))
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", seq, partial[:cut], time.Unix(101, 0))))
	require.NoError(t, routing.QuiescePolicy(t.Context()))
	require.NoError(t, routing.ResumePolicy(t.Context()))
	require.Equal(t, calls[0].Lifetime, routing.children[0].ActiveCalls()[0].Lifetime)
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", seq+uint32(cut), partial[cut:], time.Unix(102, 0))))
	require.NoError(t, routing.FinishCapture(t.Context()))
	for in := range routing.injection {
		require.NotEqual(t, "discarded-partial", in.Metadata.GetSip().GetCallId())
		if in.AfterProcess != nil {
			in.AfterProcess()
		}
	}
	require.Len(t, routing.children[0].ActiveCalls(), 1)
}

func TestTapSourceAbortJoinsParserWithoutCancelingRuntime(t *testing.T) {
	runtime, cancel := context.WithCancel(t.Context())
	defer cancel()
	routing := finiteTestRouting(t, runtime)
	message := []byte("SIP/2.0 200 OK\r\nCall-ID: source-stop\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, message, time.Unix(100, 0))))
	select {
	case in := <-routing.injection:
		require.NotNil(t, in.AfterProcess)
		defer in.AfterProcess()
	case <-time.After(5 * time.Second):
		t.Fatal("terminal output not delivered")
	}
	done := make(chan struct{})
	go func() { routing.AbortCapture(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("source abort retained a sink waiter")
	}
	require.NoError(t, runtime.Err())
	require.False(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, tapPolicyInvite("after-stop"), time.Unix(101, 0))))
	_, open := <-routing.injection
	require.False(t, open)
}

func TestTapPolicyOwnerDrainsCompleteMessagesWithFullInjectionBacklog(t *testing.T) {
	// Exercise the stable injection lane's capacity independently of SIP byte
	// quotas, whose default can legitimately refuse this many retained results.
	owner := sipretention.New(math.MaxUint64, math.MaxUint64)
	streams := *voip.GetConfig()
	streams.SIPRetention = owner
	streams.SIPRetainedPayloadBytes = math.MaxUint64
	streams.SIPRetainedMetadataBytes = math.MaxUint64
	cfg := voipprocessor.DefaultConfig()
	cfg.ApplicationFilter = tapAdmissionFilter{}
	routing, err := newTapVoIPRouting(cfg, streams, 1, nil, time.Millisecond, []string{"capture"})
	require.NoError(t, err)
	t.Cleanup(routing.Close)
	routing.Start(t.Context())
	seq := uint32(1)
	at := time.Unix(100, 0)
	for i := 0; i < cap(routing.injection); i++ {
		message := tapPolicyInvite(fmt.Sprintf("queued-%d", i))
		require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", seq, message, at)))
		seq += uint32(len(message))
		want := i + 1
		require.Eventually(t, func() bool { return len(routing.injection) == want }, time.Second, time.Millisecond)
	}
	require.Eventually(t, func() bool { return len(routing.injection) == cap(routing.injection) }, 5*time.Second, time.Millisecond, "complete accepted messages should fill the stable output lane")
	old := routing.handlers[0]
	count := 0
	done := make(chan error, 1)
	go func() { done <- routing.QuiescePolicy(t.Context()) }()
	joined := false
	for !joined {
		select {
		case err := <-done:
			require.NoError(t, err)
			joined = true
		case in := <-routing.injection:
			count++
			if in.AfterProcess != nil {
				in.AfterProcess()
			}
		}
	}
	for len(routing.injection) > 0 {
		in := <-routing.injection
		count++
		if in.AfterProcess != nil {
			in.AfterProcess()
		}
	}
	require.Equal(t, cap(routing.injection), count, "policy replacement must drain already accepted complete messages")
	require.NoError(t, routing.ResumePolicy(t.Context()))
	require.Same(t, old, routing.handlers[0], "proof-aware selection state is retained while framing restarts")
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, tapPolicyInvite("after-backlog"), at)))
	require.NoError(t, routing.FinishCapture(t.Context()))
	last := <-routing.injection
	require.Equal(t, "after-backlog", last.Metadata.GetSip().GetCallId())
	if last.AfterProcess != nil {
		last.AfterProcess()
	}
	routing.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

type tapPolicyProofFilter struct{ version atomic.Uint64 }

func (f *tapPolicyProofFilter) MatchPacket(packet gopacket.Packet) bool {
	matched, _ := f.MatchPacketWithIDs(packet)
	return matched
}
func (f *tapPolicyProofFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	matched, ids, _ := f.MatchPacketWithSelectionProof(packet)
	return matched, ids
}
func (f *tapPolicyProofFilter) MatchPacketWithSelectionProof(packet gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	version := f.version.Load()
	if version == 0 || packet.ApplicationLayer() == nil || !strings.HasPrefix(string(packet.ApplicationLayer().Payload()), "INVITE ") {
		return false, nil, nil
	}
	return true, []string{"target"}, capturepolicy.FilterSelectionProof{"target": {byte(version)}}
}
func (f *tapPolicyProofFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	version := f.version.Load()
	if version != 0 && proof["target"] == ([32]byte{byte(version)}) {
		return true, []string{"target"}
	}
	return false, nil
}

func TestTapPolicyOwnerPreservesOnlyCurrentSelectionProofs(t *testing.T) {
	for _, version := range []uint64{0, 1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			filter := &tapPolicyProofFilter{}
			filter.version.Store(1)
			cfg := voipprocessor.DefaultConfig()
			cfg.ApplicationFilter = filter
			routing, err := newTapVoIPRouting(cfg, *voip.GetConfig(), 1, nil, time.Millisecond, []string{"capture"})
			require.NoError(t, err)
			t.Cleanup(routing.Close)
			routing.Start(t.Context())
			require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, tapPolicyInvite("proof-call"), time.Unix(100, 0))))
			select {
			case in := <-routing.injection:
				require.Equal(t, "proof-call", in.Metadata.GetSip().GetCallId())
			case <-time.After(time.Second):
				t.Fatal("direct match not selected")
			}
			calls := routing.children[0].ActiveCalls()
			require.Len(t, calls, 1)
			require.NoError(t, routing.QuiescePolicy(t.Context()))
			filter.version.Store(version)
			require.NoError(t, routing.ResumePolicy(t.Context()))
			require.Equal(t, calls[0].Lifetime, routing.children[0].ActiveCalls()[0].Lifetime)
			response := []byte("SIP/2.0 180 Ringing\r\nCall-ID: proof-call\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
			require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, response, time.Unix(101, 0))))
			require.NoError(t, routing.FinishCapture(t.Context()))
			var output int
			for in := range routing.injection {
				output++
				if in.AfterProcess != nil {
					in.AfterProcess()
				}
			}
			if version == 1 {
				require.Equal(t, 1, output, "unchanged authority must retain inherited response selection")
			} else {
				require.Zero(t, output, "removed/replaced authority must not inherit old selection")
			}
		})
	}
}

func TestTapParserCancellationTargetsOriginalGeneration(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	routing := finiteTestRouting(t, parent)
	old := routing.workerCtx
	// Cancellation must target its already selected parser owner. Resolving the
	// current owner inside the callback would wait on this replacement gate and
	// could cancel a newer owner once the gate is released.
	routing.lifecycleMu.Lock()
	cancel()
	canceled := false
	select {
	case <-old.Done():
		canceled = true
	case <-time.After(time.Second):
	}
	routing.lifecycleMu.Unlock()
	require.True(t, canceled, "parent cancellation must reach its exact parser owner without waiting for replacement state")
	require.NoError(t, routing.QuiescePolicy(t.Context()))
	require.NoError(t, routing.ResumePolicy(t.Context()))
	require.NoError(t, routing.workerCtx.Err(), "retired parent callback must not cancel replacement owner")
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, tapPolicyInvite("after-old-parent"), time.Unix(100, 0))))
	require.NoError(t, routing.FinishCapture(t.Context()))
	require.Equal(t, "after-old-parent", (<-routing.injection).Metadata.GetSip().GetCallId())
}
