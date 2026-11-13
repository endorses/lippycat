package eventanalysis

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sshparser "github.com/endorses/lippycat/internal/pkg/ssh"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSSHPendingEvidenceSerialWindow(t *testing.T) {
	const half = uint64(1 << 31)
	h := sshHalf{identification: &sshparser.Identification{}, identificationPosition: sshparser.IdentificationPosition{Known: true}, identificationOffset: 65}
	h.logicalNext = 65 + half - 1
	require.True(t, h.acceptsAdvance(1), "last byte strictly below half-space remains attributable")
	require.False(t, h.acceptsAdvance(2), "reject the whole chunk that reaches half-space")
	h.logicalNext++
	require.False(t, h.acceptsAdvance(1), "exact boundary is ambiguous")
	h.logicalNext = 65 + 1<<32
	require.False(t, h.acceptsAdvance(1), "full wrap cannot reuse pending original bytes")
	h.terminal = true
	require.True(t, h.acceptsAdvance(1), "terminal observations impose no retransmission history limit")
	h.logicalNext = math.MaxUint64
	require.False(t, h.acceptsAdvance(1), "logical offset overflow is refused")
}

func TestSSHPendingBannerSerialRefusalJoinsAndPreservesPublishedBanner(t *testing.T) {
	for _, server := range []bool{false, true} {
		t.Run(map[bool]string{false: "client", true: "server"}[server], func(t *testing.T) {
			runtime, dispatcher, sink := sshRuntime(t, eventconfig.DefaultSSH())
			source := Source{NodeID: "serial-window", InterfaceName: "fixture0"}
			at := time.Unix(1800000000, 0)
			observeSSHSegment(t, runtime, source, true, layers.TCP{Seq: 0xfffffff8, SYN: true}, nil, at, false)
			observeSSHSegment(t, runtime, source, false, layers.TCP{Seq: 0xfffffff8, Ack: 0xfffffff9, SYN: true, ACK: true}, nil, at, false)
			observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: 0xfffffff9, Ack: 0xfffffff9, ACK: true}, []byte("SSH-2.0-pending\r\n"), at.Add(time.Millisecond), false)
			require.Len(t, sshOutput(t, dispatcher, sink), 1)
			require.Len(t, runtime.activeTCPFlows, 1)
			var owner *applicationStream
			for _, stream := range runtime.activeTCPFlows {
				owner = stream
			}
			index := 0
			if server {
				index = 1
			}
			half := &owner.ssh.halves[index]
			require.True(t, half.identificationPosition.Known)
			require.Zero(t, half.identificationOffset)
			// Advance only the synthetic logical cursor: no multi-gigabyte fixture or
			// resource allowance is needed to test TCP's exact serial boundary.
			half.logicalNext = 1 << 31
			before := runtime.stats.ReassemblyAborts
			owner.feedSSH(index, []byte{0}, half.last, reassembly.Sequence(0xfffffff9).Add(1<<31), true)
			require.Equal(t, before+1, runtime.stats.ReassemblyAborts)
			require.Nil(t, owner.ssh)
			require.Zero(t, runtime.stats.SSH.ReservedBytes)
			require.Zero(t, runtime.stats.SSH.ActiveFlows)
			for _, event := range sshOutput(t, dispatcher, sink) {
				require.Equal(t, events.SSHStatusBanner, event.Status)
			}
			runtime.EOF()
			require.Zero(t, runtime.ReassemblyRetentionStats().Used)
			require.Zero(t, runtime.Stats().SSH.ReservedBytes)
		})
	}
}

type sshQuotaRefusedGather struct{ reassembly.ScatterGather }

func (sshQuotaRefusedGather) Lengths() (int, int) { return 1 << 20, 0 }
func (sshQuotaRefusedGather) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return reassembly.TCPDirClientToServer, false, false, 0
}
func (sshQuotaRefusedGather) Fetch(int) []byte {
	panic("SSH Fetch must follow existing shared quota admission")
}

func TestSSHRecognitionQuotaRefusalPrecedesLazyFetch(t *testing.T) {
	r := genericRetentionRuntime(t, 64<<10)
	s := &applicationStream{runtime: r}
	require.True(t, s.reassembleSSH(sshQuotaRefusedGather{}, 0))
	require.True(t, s.integrityFailed)
	require.Nil(t, s.ssh)
	require.Positive(t, r.ReassemblyRetentionStats().BufferRejected)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}
