package radius

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCaptureReplayOwnerLookupNeverCreatesOrAdvancesState(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{})
	require.NoError(t, err)
	defer p.Close()
	initialValidation, initialCorrelation := p.Stats()
	for range 10 {
		require.Nil(t, p.LookupReplayOwner("missing"))
		require.Nil(t, p.LookupReplayOwner(""))
	}
	validation, correlation := p.Stats()
	require.Equal(t, initialValidation, validation)
	require.Equal(t, initialCorrelation, correlation)
	require.Nil(t, p.replayOwners)
	owner, err := p.AcquireReplayOwner("pass")
	require.NoError(t, err)
	require.Same(t, owner, p.LookupReplayOwner("pass"))
	require.False(t, owner.clock.known)
	require.NoError(t, p.AdvanceReplayOwner(owner, time.Time{}))
	validation, correlation = p.Stats()
	for range 10 {
		require.Same(t, owner, p.LookupReplayOwner("pass"))
	}
	afterValidation, afterCorrelation := p.Stats()
	require.Equal(t, validation, afterValidation)
	require.Equal(t, correlation, afterCorrelation)
	require.NoError(t, p.RetireReplayOwner(owner))
	require.Nil(t, p.LookupReplayOwner("pass"))
	require.Empty(t, owner.Identity())
	fresh, err := p.AcquireReplayOwner("pass")
	require.NoError(t, err)
	require.NotSame(t, owner, fresh)
	require.Same(t, fresh, p.LookupReplayOwner("pass"))
	p.Close()
	require.Nil(t, p.LookupReplayOwner("pass"))
	require.Nil(t, (*CaptureProcessor)(nil).LookupReplayOwner("pass"))
}

func TestCaptureReplayOwnerLookupRejectsCoreRetiredHandle(t *testing.T) {
	p, err := NewCaptureProcessor(CaptureScope{})
	require.NoError(t, err)
	defer p.Close()
	owner, err := p.AcquireReplayOwner("pass")
	require.NoError(t, err)
	// A core-retired handle is never returned even while its wrapper lookup
	// remains reachable until the capture owner performs final cleanup.
	require.NoError(t, p.correlator.RetireReplayOwner(owner))
	before := p.correlator.Stats()
	require.Nil(t, p.LookupReplayOwner("pass"))
	require.Equal(t, before, p.correlator.Stats())
}
