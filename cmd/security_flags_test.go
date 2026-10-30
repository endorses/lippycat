//go:build all || hunter || processor || tap

package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTransportSecurityFlagsRejectNumericBooleans(t *testing.T) {
	roles := map[string]bool{"hunt": true, "process": true, "tap": true}
	for _, command := range rootCmd.Commands() {
		if !roles[command.Name()] {
			continue
		}
		for _, name := range []string{"insecure", "tls-skip-verify", "tls-client-auth"} {
			flag := command.Flags().Lookup(name)
			if flag == nil {
				flag = command.PersistentFlags().Lookup(name)
			}
			if flag == nil {
				require.NotEqual(t, "insecure", name, "capture and processor commands must expose their explicit transport choice")
				continue
			}
			t.Run(command.Name()+"/"+name, func(t *testing.T) {
				value, changed := flag.Value.String(), flag.Changed
				t.Cleanup(func() {
					require.NoError(t, flag.Value.Set(value))
					flag.Changed = changed
				})
				require.Equal(t, "bool", flag.Value.Type())
				require.Equal(t, "true", flag.NoOptDefVal)
				for _, invalid := range []string{"1", "0", "on", "invalid"} {
					require.Error(t, flag.Value.Set(invalid), "security flags must accept true/false only")
					require.Equal(t, value, flag.Value.String(), "invalid values must not change the selected transport")
				}
				require.NoError(t, flag.Value.Set("true"))
				require.Equal(t, "true", flag.Value.String())
				require.NoError(t, flag.Value.Set("false"))
				require.Equal(t, "false", flag.Value.String())
			})
		}
	}
}
