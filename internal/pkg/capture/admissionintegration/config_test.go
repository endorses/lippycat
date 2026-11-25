package admissionintegration

import (
	"context"
	"math"
	"runtime"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestAdmissionConfigPureRepresentationMatchesExistingSessionBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*mediaadmission.Config)
	}{
		{"endpoint narrowing", func(c *mediaadmission.Config) { c.EndpointCapacity = 1<<30 + 1 }},
		{"initial evidence bound", func(c *mediaadmission.Config) { c.ShadowEvidenceCapacity = 1<<24 + 1 }},
		{"ring evidence bound", func(c *mediaadmission.Config) { c.ShadowEvidenceCapacity = 1<<22 + 1 }},
		{"domain bound", func(c *mediaadmission.Config) {
			c.InterfaceDomains = map[string]mediaadmission.DomainID{"capture": 4096}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := mediaadmission.DefaultConfig()
			config.Enabled = true
			tc.edit(&config)
			before := config
			err := ValidateConfig(config)
			require.Error(t, err)
			session, actual := NewSession(context.Background(), config)
			require.EqualError(t, actual, err.Error(), "refusal precedes metadata/backend initialization")
			require.Nil(t, session)
			require.Equal(t, before, config)
			config.Enabled = false
			require.NoError(t, ValidateConfig(config), "disabled sessions never narrow to kernel representations")
			session, err = NewSession(context.Background(), config)
			require.NoError(t, err)
			require.Nil(t, session.Metadata)
			require.Nil(t, session.Controller)
			require.Nil(t, session.Installer())
			require.NoError(t, session.Close())
		})
	}
	config := mediaadmission.DefaultConfig()
	config.Enabled = true
	config.EndpointCapacity, config.ShadowEvidenceCapacity = 1<<30, 1<<22
	config.ShadowSampleEvery = math.MaxUint32
	config.InterfaceDomains = map[string]mediaadmission.DomainID{"capture": 4095}
	if runtime.GOOS == "linux" {
		require.NoError(t, ValidateConfig(config), "exact existing representation maxima remain accepted without allocation")
	} else {
		require.ErrorContains(t, ValidateConfig(config), "requires Linux")
	}
	config.Enabled = false
	config.InterfaceDomains["capture"] = math.MaxUint32
	require.NoError(t, ValidateConfig(config))
	config.PendingBytes = 0
	require.Error(t, ValidateConfig(config), "disabled still checks ordinary typed limits")
}
