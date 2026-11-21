package eventanalysis

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func genericSSHBanner(t *testing.T, r *Runtime, node string) *applicationStream {
	t.Helper()
	source := Source{NodeID: node}
	at := time.Unix(12000, 0)
	sshHandshake(t, r, source, at, false)
	observeSSHSegment(t, r, source, true, layers.TCP{Seq: 1001, ACK: true}, []byte("SSH-2.0-shared\r\n"), at, false)
	return genericHTTPStream(t, r, node)
}

func TestGenericSSHWorkspaceCompetesWithHTTPSharedOwner(t *testing.T) {
	workspace := genericHTTPWorkspace(t)
	// Measure the existing connection/context/probe claims through the actual
	// same-input path, then remove half of the second parser's fixed claim.
	// This leaves room for its preflight but not its parser allocation, without
	// assuming descriptor sizes or introducing a different operational default.
	probe := genericRetentionRuntime(t, workspace+(1<<20))
	genericHTTPPending(t, probe, "retained-http")
	require.NotNil(t, genericSSHBanner(t, probe, "first-ssh").ssh)
	firstPeak := probe.ReassemblyRetentionStats().Peak
	require.NotNil(t, genericSSHBanner(t, probe, "second-ssh").ssh)
	limit := probe.ReassemblyRetentionStats().Peak - uint64(sshFlowReservationBytes)/2
	require.Greater(t, limit, firstPeak)
	probe.EOF()
	require.Zero(t, probe.ReassemblyRetentionStats().Used)
	r := genericRetentionRuntime(t, limit)
	http := genericHTTPPending(t, r, "retained-http")
	beforeSSH := r.ReassemblyRetentionStats().Used
	first := genericSSHBanner(t, r, "first-ssh")
	require.NotNil(t, first.ssh)
	require.GreaterOrEqual(t, r.ReassemblyRetentionStats().Used-beforeSSH, uint64(sshFlowReservationBytes))
	second := genericSSHBanner(t, r, "second-ssh")
	require.Nil(t, second.ssh)
	require.True(t, second.sshRejected)
	require.Zero(t, second.retainedSSHParser)
	require.Equal(t, 1, r.Stats().SSH.ActiveFlows)
	require.Equal(t, sshFlowReservationBytes, r.Stats().SSH.ReservedBytes)
	require.EqualValues(t, 1, r.Stats().SSH.Rejected)
	require.EqualValues(t, 1, r.ReassemblyRetentionStats().WorkspaceRejected)
	require.False(t, http.integrityFailed)
	require.NotNil(t, http.reverse.httpCloseBody)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.Zero(t, r.Stats().SSH.ReservedBytes)
	genericSSHBanner(t, r, "fresh-ssh")
	require.Equal(t, 1, r.Stats().SSH.ActiveFlows)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestGenericSSHWorkspaceIndependentQuotaDoesNotAcquireSharedClaim(t *testing.T) {
	r := genericRetentionRuntime(t, 1<<20)
	policy := eventconfig.DefaultSSH()
	policy.MaxFlows = 1
	r.cfg.Policy.SSH = &policy
	first := genericSSHBanner(t, r, "quota-owner")
	require.EqualValues(t, sshFlowReservationBytes, first.retainedSSHParser)
	second := genericSSHBanner(t, r, "quota-refused")
	require.Nil(t, second.ssh)
	require.True(t, second.sshRejected)
	require.Zero(t, second.retainedSSHParser)
	require.EqualValues(t, 1, r.Stats().SSH.Rejected)
	require.Equal(t, sshFlowReservationBytes, r.Stats().SSH.ReservedBytes)
	require.Zero(t, r.ReassemblyRetentionStats().WorkspaceRejected, "the original independent quota refuses before shared admission")
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.Zero(t, r.Stats().SSH.ReservedBytes)
}

func TestGenericSSHWorkspaceRetainedThroughSynchronousTerminalProjection(t *testing.T) {
	r, observer := genericWorkspaceProjectionRuntime(t, 1<<20)
	genericSSHBanner(t, r, "projection-ssh")
	var terminal int
	var usedAtTerminal uint64
	observer.observe = func(event events.Event) {
		if ssh, ok := event.(events.SSHEvent); ok && ssh.Status == events.SSHStatusPartial {
			terminal++
			usedAtTerminal = r.ReassemblyRetentionStats().Used
		}
	}
	r.EOF()
	require.Equal(t, 1, terminal)
	require.GreaterOrEqual(t, usedAtTerminal, uint64(sshFlowReservationBytes), "parser ownership includes the synchronous terminal product handoff")
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.Zero(t, r.Stats().SSH.ReservedBytes)
}

func TestGenericSSHWorkspaceReleasedByNativeTerminalPaths(t *testing.T) {
	for _, boundary := range []string{"eof", "expiry", "reset", "close", "conflict", "gap"} {
		t.Run(boundary, func(t *testing.T) {
			r := genericRetentionRuntime(t, 1<<20)
			stream := genericSSHBanner(t, r, "terminal-ssh")
			require.NotNil(t, stream.ssh)
			require.GreaterOrEqual(t, r.ReassemblyRetentionStats().Used, uint64(sshFlowReservationBytes))
			switch boundary {
			case "eof":
				r.EOF()
			case "expiry":
				r.Expire(time.Unix(12000, 0).Add(6 * time.Minute))
			case "reset":
				require.NoError(t, r.Reset())
			case "close":
				r.Close()
			case "conflict":
				observeSSHSegment(t, r, Source{NodeID: "terminal-ssh"}, true, layers.TCP{Seq: 1001, ACK: true}, []byte("X"), time.Unix(12000, 0), false)
				require.True(t, stream.integrityFailed)
				require.Less(t, r.ReassemblyRetentionStats().Used, uint64(sshFlowReservationBytes))
				r.EOF()
			case "gap":
				observeSSHSegment(t, r, Source{NodeID: "terminal-ssh"}, true, layers.TCP{Seq: 2000, ACK: true}, []byte("after gap"), time.Unix(12000, 0), false)
				r.Expire(time.Unix(12000, 0).Add(6 * time.Minute))
			}
			require.Zero(t, r.ReassemblyRetentionStats().Used)
			require.Zero(t, r.Stats().SSH.ActiveFlows)
			require.Zero(t, r.Stats().SSH.ReservedBytes)
		})
	}
}
