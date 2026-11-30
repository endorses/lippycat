package radius

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestLegacyRadiusDomainCannotBypassReplayOwnerAdmission(t *testing.T) {
	c, _ := testCorrelator(t, CorrelatorConfig{})
	before := c.Stats()
	domain := clockdomain.NewReplay()
	require.True(t, domain.Valid())
	require.Nil(t, c.ProcessDomain(domain, correlationObservation(t, 1, 1, 1, 1), time.Unix(100, 0)))
	c.AdvanceDomain(domain, time.Unix(1000, 0))
	c.ResetDomain(domain)
	c.ResetDomainStats(domain)
	require.Equal(t, CorrelatorStats{}, c.DomainStats(domain))
	require.Equal(t, before, c.Stats())
}
