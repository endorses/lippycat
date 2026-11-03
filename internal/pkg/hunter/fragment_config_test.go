//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestFragmentConfigurationRefusalPrecedesPersistentState(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for _, family := range []string{"ipv4_defrag", "ipv6_defrag"} {
		t.Run(family, func(t *testing.T) {
			viper.Reset()
			viper.Set(family+".max_datagrams", "SECRET-invalid")
			root := filepath.Join(t.TempDir(), "persistent")
			owner, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", EventSpoolDir: root})
			require.Nil(t, owner)
			require.ErrorContains(t, err, family+".max_datagrams")
			require.NotContains(t, err.Error(), "SECRET")
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}
