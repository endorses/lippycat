package pcaptypes

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestLivePromiscuousTypedOverrideAndLegacyOmission(t *testing.T) {
	previousViper := *viper.GetViper()
	viper.Reset()
	t.Cleanup(func() { *viper.GetViper() = previousViper })
	for _, ambient := range []bool{false, true} {
		viper.Set("promiscuous", ambient)
		source := CreateLiveInterface("not-opened").(*liveInterface)
		require.Equal(t, ambient, source.promiscuousMode(), "nil retains other-role legacy configuration")
		for _, requested := range []bool{false, true} {
			value := requested
			require.NoError(t, source.ConfigurePromiscuous(value))
			value = !value
			require.Equal(t, requested, source.promiscuousMode())
			require.Equal(t, ambient, viper.GetBool("promiscuous"), "configuration is not rewritten")
		}
	}
}
