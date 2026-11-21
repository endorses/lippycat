//go:build tap || all

package tap

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapInterfaceDomainsRejectBeforeActualCommandStartup(t *testing.T) {
	for _, key := range []string{"interface_domains", "rtp_ebpf.interface_domains"} {
		for _, raw := range []string{"true", "1.5", "-1", "4294967296", "'+1'", "null"} {
			t.Run(key+"/"+raw, func(t *testing.T) {
				previous, previousContext := *viper.GetViper(), voipTapCmd.Context()
				t.Cleanup(func() { *viper.GetViper() = previous; voipTapCmd.SetContext(previousContext) })
				*viper.GetViper() = *viper.New()
				path := filepath.Join(t.TempDir(), "selected.yaml")
				text := "tap:\n  voip:\n    interface_domains:\n      eth0: " + raw + "\n"
				if key != "interface_domains" {
					text = "tap:\n  voip:\n    rtp_ebpf:\n      interface_domains:\n        eth0: " + raw + "\n"
				}
				require.NoError(t, os.WriteFile(path, []byte(text), 0600))
				require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
				// The real parent preflight calls prepareTapVoIPCommand before any debug,
				// source, processor output or admission session can be constructed.
				err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
				require.ErrorContains(t, err, "tap.voip."+key)
				require.Equal(t, previousContext, voipTapCmd.Context(), "invalid preparation must not publish a command candidate")
			})
		}
	}
}

func TestTapInterfaceDomainsTypedMaximumRemainsIndependentOfDefault(t *testing.T) {
	v := viper.New()
	v.Set("tap.voip.interface_domains", map[string]mediaadmission.DomainID{"zero": 0, "max": math.MaxUint32})
	got, err := cmdutil.ReadInterfaceDomains(v, "tap.voip.interface_domains")
	require.NoError(t, err)
	require.Equal(t, map[string]mediaadmission.DomainID{"zero": 0, "max": math.MaxUint32}, got)
}
