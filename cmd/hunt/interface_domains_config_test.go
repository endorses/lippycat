//go:build hunter || all

package hunt

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

func TestHunterInterfaceDomainsRejectCoercionInActualPreflight(t *testing.T) {
	for _, key := range []string{"hunter.voip.interface_domains", "hunter.voip.rtp_ebpf.interface_domains"} {
		for _, value := range []any{true, 1.5, -1, uint64(math.MaxUint32) + 1, "+1", "-1", nil, []any{1}} {
			t.Run(key+"/"+interfaceDomainCaseName(value), func(t *testing.T) {
				f := newHunterPreflightFixture(t, "voip")
				setHunterPreflightLeaf(f.settings, key, map[string]any{"eth0": value})
				setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "0.0.0.0:0")
				f.load(t)
				err := HuntCmd.PersistentPreRunE(voipHuntCmd, nil)
				require.ErrorContains(t, err, key)
				require.NotContains(t, err.Error(), "debug")
				require.Zero(t, f.runtimeEntered)
				f.assertNoStores(t)
			})
		}
	}
}

func interfaceDomainCaseName(value any) string {
	switch value.(type) {
	case bool:
		return "boolean"
	case float64:
		return "fraction"
	case int:
		return "negative"
	case uint64:
		return "overflow"
	case string:
		return value.(string)
	case nil:
		return "null"
	default:
		return "collection"
	}
}

func TestHunterInterfaceDomainsFullWidthRemainDistinctInNativePartition(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	setHunterPreflightLeaf(f.settings, "hunter.voip.interface_domains", map[string]any{"zero": 0, "max": uint64(math.MaxUint32)})
	f.load(t)
	f.command.SetArgs(nil)
	require.NoError(t, f.command.Execute())
	require.Equal(t, map[string]mediaadmission.DomainID{"zero": 0, "max": math.MaxUint32}, f.effective.VoIPInterfaceDomains)
	// This is the native factory's actual partitioning function. The valid
	// full-width maximum must remain distinct from the default; out-of-range
	// inputs are rejected above before partitioning.
	partitions, err := admissionHunterConfigs(mediaadmission.Config{InterfaceDomains: f.effective.VoIPInterfaceDomains}, []string{"zero", "max"}, *voip.DefaultConfig())
	require.NoError(t, err)
	require.Len(t, partitions, 2)
	require.EqualValues(t, 0, partitions[0].domain)
	require.EqualValues(t, math.MaxUint32, partitions[1].domain)
	f.assertNoStores(t)
}
