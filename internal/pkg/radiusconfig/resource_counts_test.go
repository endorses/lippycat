package radiusconfig

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRadiusResourceCountsRetainDecimalAcrossSources(t *testing.T) {
	yaml := "radius:\n  max_candidates: '010'\n  max_per_key: '010'\n  max_suppression_keys: '010'\n  candidate_bytes: '010000000'\n  total_bytes: '020000000'\n"
	for _, source := range []string{"yaml", "environment", "flag"} {
		t.Run(source, func(t *testing.T) {
			values := []struct{ leaf, text string }{{"max_candidates", "010"}, {"max_per_key", "010"}, {"max_suppression_keys", "010"}, {"candidate_bytes", "010000000"}, {"total_bytes", "020000000"}}
			args := []string{}
			input := ""
			if source == "yaml" {
				input = yaml
			}
			for _, value := range values {
				if source == "environment" {
					t.Setenv("LIPPYCAT_RADIUS_"+strings.ToUpper(value.leaf), value.text)
				}
				if source == "flag" {
					args = append(args, "--radius-"+strings.ReplaceAll(value.leaf, "_", "-"), value.text)
				}
			}
			cmd, v := setup(t, input, args...)
			config, err := Resolve(cmd, v)
			require.NoError(t, err)
			require.Equal(t, 10, config.Correlation.MaxCandidates)
			require.Equal(t, 10, config.Correlation.MaxPerKey)
			require.Equal(t, 10, config.Correlation.MaxSuppressionKeys)
			require.EqualValues(t, 10_000_000, config.Correlation.CandidateBytes)
			require.EqualValues(t, 20_000_000, config.Correlation.TotalBytes)
		})
	}
}

func TestRadiusResourceCountsRejectWeakNativeTypesAndOverflow(t *testing.T) {
	for _, key := range []string{"max_candidates", "max_per_key", "max_suppression_keys", "candidate_bytes", "total_bytes"} {
		for _, raw := range []any{float64(1), float32(1), true, nil, []int{1}, map[string]any{"secret": "value"}, "+1", "-1", "1.0", "1e3", "0x10", "", "18446744073709551616", uint64(math.MaxUint64)} {
			t.Run(key+fmt.Sprintf("/%T/%v", raw, raw), func(t *testing.T) {
				cmd, v := setup(t, "")
				v.Set("radius", map[string]any{key: raw})
				_, err := Resolve(cmd, v)
				require.Error(t, err)
				require.Contains(t, err.Error(), "radius."+key)
				require.NotContains(t, err.Error(), "secret")
			})
		}
		t.Run(key+"/yaml-null", func(t *testing.T) {
			cmd, v := setup(t, "radius:\n  "+key+": null\n")
			_, err := Resolve(cmd, v)
			require.ErrorContains(t, err, "radius."+key)
		})
		t.Run(key+"/native-zero", func(t *testing.T) {
			cmd, v := setup(t, "")
			v.Set("radius."+key, 0)
			_, err := Resolve(cmd, v)
			require.Error(t, err, "explicit zero must not default")
		})
	}
}

func TestRadiusResourceFlagSurfaceAndPrecedence(t *testing.T) {
	for _, item := range []struct{ leaf, def, kind, good string }{{"max_candidates", "65536", "int", "10"}, {"max_per_key", "4", "int", "10"}, {"max_suppression_keys", "65536", "int", "10"}, {"candidate_bytes", "67108864", "int64", "1048576"}, {"total_bytes", "100663296", "int64", "100663297"}} {
		t.Run(item.leaf, func(t *testing.T) {
			env := "LIPPYCAT_RADIUS_" + strings.ToUpper(item.leaf)
			flag := "radius-" + strings.ReplaceAll(item.leaf, "_", "-")
			cmd, v := setup(t, "radius:\n  "+item.leaf+": true\n", "--"+flag, item.good)
			t.Setenv(env, "invalid-env")
			require.Equal(t, item.kind, cmd.Flags().Lookup(flag).Value.Type())
			require.Equal(t, item.def, cmd.Flags().Lookup(flag).DefValue)
			_, err := Resolve(cmd, v)
			require.NoError(t, err, "changed flag wins invalid lower file/env")
			cmd, v = setup(t, "radius:\n  "+item.leaf+": false\n")
			t.Setenv(env, item.good)
			_, err = Resolve(cmd, v)
			require.NoError(t, err, "documented env wins native file")
			t.Setenv(env, "")
			_, err = Resolve(cmd, v)
			require.ErrorContains(t, err, "radius."+item.leaf)
			for _, bad := range []string{"+1", "-1", "0x10", "1.0", "1e3", "18446744073709551616"} {
				command := &cobra.Command{}
				RegisterFlags(command)
				require.Error(t, command.ParseFlags([]string{"--" + flag, bad}))
			}
		})
	}
}
