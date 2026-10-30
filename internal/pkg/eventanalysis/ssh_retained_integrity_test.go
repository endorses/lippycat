package eventanalysis

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sshparser "github.com/endorses/lippycat/internal/pkg/ssh"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSSHParserRetainedOverlapAfterNativeRelease(t *testing.T) {
	for _, server := range []bool{false, true} {
		for _, stage := range []string{"prefix", "banner", "header", "packet", "pending_banner", "pending_terminator"} {
			t.Run(map[bool]string{false: "client", true: "server"}[server]+"/"+stage, func(t *testing.T) {
				runtime, dispatcher, sink := sshRuntime(t, eventconfig.DefaultSSH())
				source := Source{NodeID: "retained-ssh", InterfaceName: "fixture0"}
				at := time.Unix(1800000000, 0)
				// SYN payload starts at zero: signature recognition crosses uint32 wrap.
				seq := uint32(0xfffffffd)
				observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: seq, SYN: true}, []byte("SS"), at, false)
				start := seq + 1
				next := start + 2
				retainedSeq := start
				retained := []byte("SS")
				if stage != "prefix" {
					part := []byte("H-2.0-fixture")
					if stage == "header" || stage == "packet" || stage == "pending_banner" || stage == "pending_terminator" {
						part = append(part, '\r', '\n')
					}
					observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: next, ACK: true}, part, at.Add(time.Millisecond), false)
					next += uint32(len(part))
					if stage == "header" || stage == "packet" || stage == "pending_banner" || stage == "pending_terminator" {
						packet := binary.BigEndian.AppendUint32(nil, 20)
						packet = append(packet, 4, 20, 1, 2, 3)
						if stage == "header" {
							packet = packet[:3]
						}
						retainedSeq, retained = next, packet
						observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: next, ACK: true}, packet, at.Add(2*time.Millisecond), false)
						if stage == "pending_banner" {
							retainedSeq, retained = start, []byte("SSH-2.0-fixture\r\n")
						}
						if stage == "pending_terminator" {
							retainedSeq, retained = start+uint32(len("SSH-2.0-fixture")), []byte("\r\n")
						}
					}
				}
				before := runtime.Stats()
				observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: retainedSeq, ACK: true}, retained, at.Add(3*time.Millisecond), false)
				require.Equal(t, before.ReassemblyAborts, runtime.Stats().ReassemblyAborts, "identical retained overlap is benign")
				conflict := append([]byte(nil), retained...)
				conflict[0] ^= 1
				observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: retainedSeq, ACK: true}, conflict, at.Add(4*time.Millisecond), false)
				require.EqualValues(t, 1, runtime.Stats().ReassemblyAborts)
				require.Zero(t, runtime.Stats().SSH.ActiveFlows)
				require.Zero(t, runtime.Stats().SSH.ReservedBytes)
				for _, event := range sshOutput(t, dispatcher, sink) {
					require.Equal(t, events.SSHStatusBanner, event.Status, "conflict cannot synthesize terminal SSH output")
				}
				// Distinct opening SYN starts a healthy generation.
				observeSSHSegment(t, runtime, source, !server, layers.TCP{Seq: 10000, SYN: true}, []byte("SSH-2.0-fresh\r\n"), at.Add(5*time.Millisecond), false)
				require.EqualValues(t, 1, runtime.Stats().SSH.ActiveFlows)
				runtime.EOF()
				require.Zero(t, runtime.Stats().SSH.ActiveFlows)
				require.Zero(t, runtime.Stats().SSH.ReservedBytes)
			})
		}
	}
}

func TestSSHRetainedComparisonDirectionAndReleasedBytes(t *testing.T) {
	s := &applicationStream{ssh: &sshConnection{}}
	require.NoError(t, s.ssh.halves[0].parser.FeedAt([]byte("SSH-2.0-client"), 100, nil))
	require.NoError(t, s.ssh.halves[1].parser.FeedAt([]byte("SSH-2.0-server"), 100, nil))
	require.Zero(t, s.compareSSHRetainedOverlap(reassembly.TCPDirClientToServer, 100, []byte("SSH-2.0-client")))
	require.Equal(t, 6, s.compareSSHRetainedOverlap(reassembly.TCPDirServerToClient, 108, []byte("client")))
	require.NoError(t, s.ssh.halves[0].parser.FeedAt([]byte("\r\n"), 114, nil))
	require.Zero(t, s.compareSSHRetainedOverlap(reassembly.TCPDirClientToServer, 100, []byte("malicious old banner")), "emitted identification no longer owns raw bytes")
	s.ssh.halves[1].parser.Stop(sshparser.StopGap)
	require.Zero(t, s.compareSSHRetainedOverlap(reassembly.TCPDirServerToClient, 100, []byte("malicious old banner")))
}

func TestSSHPendingBannerReleasedAfterTerminal(t *testing.T) {
	for _, terminator := range []string{"\n", "\r\n"} {
		t.Run(map[string]string{"\n": "LF", "\r\n": "CRLF"}[terminator], func(t *testing.T) {
			runtime, dispatcher, sink := sshRuntime(t, eventconfig.DefaultSSH())
			source := Source{NodeID: "ssh-banner-owner", InterfaceName: "fixture0"}
			at := time.Unix(1800000000, 0)
			banner := []byte("SSH-2.0-pending" + terminator)
			observeSSHSegment(t, runtime, source, true, layers.TCP{Seq: 1000, SYN: true}, banner, at, false)
			next := uint32(1001 + len(banner))
			// Valid 16-byte cleartext NEWKEYS framing terminates this half.
			packet := binary.BigEndian.AppendUint32(nil, 12)
			packet = append(packet, 10, 21)
			packet = append(packet, make([]byte, 10)...)
			observeSSHSegment(t, runtime, source, true, layers.TCP{Seq: next, ACK: true}, packet, at.Add(time.Millisecond), false)
			before := sshOutput(t, dispatcher, sink)
			require.Len(t, before, 2)
			conflict := append([]byte(nil), banner...)
			conflict[0] ^= 1
			observeSSHSegment(t, runtime, source, true, layers.TCP{Seq: 1001, ACK: true}, conflict, at.Add(2*time.Millisecond), false)
			require.Zero(t, runtime.Stats().ReassemblyAborts, "terminal half no longer owns pending banner evidence")
			runtime.EOF()
			require.Len(t, sshOutput(t, dispatcher, sink), 2)
		})
	}
}
