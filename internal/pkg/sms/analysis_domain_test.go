package sms

import (
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestAnalysisDomainsShareCapacityAndKeepIndependentClocks(t *testing.T) {
	a := NewAssembler(Config{MaxAssemblies: 2, Lifetime: time.Minute})
	at := time.Unix(100, 0)
	replay := a.AddDomain("replay/one", "same-source", segment(1, "old replay"), at)
	live := a.AddDomain("live", "same-source", segment(1, "live "), at)
	require.Equal(t, AssemblyPending, replay.Assembly.Status)
	require.Equal(t, AssemblyPending, live.Assembly.Status)
	require.Equal(t, AssemblyResourceLimited, a.AddDomain("replay/two", "same-source", segment(2, "new replay"), at).Assembly.Status, "domains share the configured capacity")
	expired := a.ExpireDomain("replay/one", at.Add(time.Hour))
	require.Len(t, expired, 1)
	require.Equal(t, replay.Assembly.ID, expired[0].Assembly.ID)
	complete := a.AddDomain("live", "same-source", segment(2, "continues"), at.Add(time.Second))
	require.Equal(t, AssemblyComplete, complete.Assembly.Status)
	require.Equal(t, "live continues", complete.Assembly.Text)
	// A backward-time pass has independent grouping and no inherited high-water.
	next := a.AddDomain("replay/two", "same-source", segment(2, "new replay"), at.Add(-time.Hour))
	require.Equal(t, AssemblyPending, next.Assembly.Status)
	require.Equal(t, []uint8{1}, next.Assembly.Missing)
	a.ForgetDomain("replay/two")
	require.Equal(t, 1, a.Stats().Assemblies)
	require.Equal(t, complete.Assembly.ID, a.AddDomain("live", "same-source", segment(2, "continues"), at.Add(time.Second)).Assembly.ID)
}
