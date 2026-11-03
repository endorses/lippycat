package source

import (
	"testing"

	"github.com/spf13/viper"
)

func TestLocalSourceFragmentRefusalPrecedesCapture(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
		t.Run(family, func(t *testing.T) {
			viper.Reset()
			viper.Set(family+".max_datagrams", 0)
			assertDetectorRefusalBeforeLocalCapture(t, family+".max_datagrams")
		})
	}
}
