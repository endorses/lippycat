package types

import (
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestSMSDisplayAnalysisDomainAliasesAndRetirement(t *testing.T) {
	part := func(n uint8) *sms.Message {
		return &sms.Message{Status: sms.StatusDecoded, Direction: sms.DirectionMO, To: "+123", Text: "part", Concat: &sms.Concatenation{Reference: 42, ReferenceBits: 8, Total: 2, Part: n}, Assembly: sms.AssemblyInfo{ID: "producer", Status: sms.AssemblyPending}}
	}
	at := time.Unix(100, 0)
	var a SMSDisplayAssembler
	replay := a.AddDomain("replay/one", "same", part(1), at)
	live := a.AddDomain("live", "same", part(1), at)
	require.NotEqual(t, replay.Assembly.ID, live.Assembly.ID)
	require.Len(t, a.ExpireDomain("replay/one", at.Add(time.Hour)), 1)
	require.Len(t, a.aliases, 1)
	completed := a.AddDomain("live", "same", part(2), at.Add(time.Second))
	require.Equal(t, sms.AssemblyComplete, completed.Assembly.Status)
	a.AddDomain("replay/two", "same", part(1), at.Add(-time.Hour))
	a.ForgetDomain("replay/two")
	require.Len(t, a.aliases, 1)
	require.Equal(t, 1, a.assembler.Stats().Assemblies)
	require.Equal(t, sms.AssemblyPending, replay.Assembly.Status, "retirement preserves independently owned snapshots")
	require.Equal(t, sms.AssemblyComplete, completed.Assembly.Status)
}
