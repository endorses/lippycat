package radiusconfig

import (
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRADIUSSettingsSelectAndRetainTypedValues(t *testing.T) {
	options := []struct {
		name, text, yaml string
	}{
		{"port", "1912, 1913", "[1912, '1913']"},
		{"username", "Alice@example.test", "Alice@example.test"},
		{"mac", "AA-BB-CC-DD-EE-FF", "AA-BB-CC-DD-EE-FF"},
		{"mac-profile", radius.MACProfileUppercaseHyphen, radius.MACProfileUppercaseHyphen},
		{"attribute", "010361,010362", "['010361', '010362']"},
		{"line-profile", "nas-port-id", "nas-port-id"},
		{"line-id", "line-A", "line-A"},
		{"operator-scope", "operator-A", "operator-A"},
		{"profile-revision", "rev-A", "rev-A"},
		{"protocol-scope", "auth-accounting-udp", "auth-accounting-udp"},
		{"transaction-timeout", "15s", "15s"},
		{"quiet-guard", "20s", "20s"},
		{"cleanup-interval", "750ms", "750ms"},
	}
	for _, source := range []string{"yaml", "environment", "flag"} {
		t.Run(source, func(t *testing.T) {
			var yaml strings.Builder
			yaml.WriteString("radius:\n")
			var flags []string
			for _, option := range options {
				key, flag, env := radiusSettingNames(option.name)
				native := option.yaml
				switch source {
				case "environment":
					native = "null"
					t.Setenv(env, option.text)
				case "flag":
					native = "null"
					t.Setenv(env, "")
					if option.name == "attribute" {
						for _, attribute := range strings.Split(option.text, ",") {
							flags = append(flags, "--"+flag, attribute)
						}
					} else {
						flags = append(flags, "--"+flag, option.text)
					}
				}
				yaml.WriteString("  " + strings.TrimPrefix(key, "radius.") + ": " + native + "\n")
			}
			cmd, v := setup(t, yaml.String(), flags...)
			c, err := Resolve(cmd, v)
			require.NoError(t, err)
			require.Equal(t, []uint16{1912, 1913}, c.Ports)
			require.Equal(t, radius.CaptureScope{OperatorScope: "operator-A", ProfileRevision: "rev-A"}, c.Scope)
			require.Equal(t, 15*time.Second, c.Correlation.Lifetime)
			require.Equal(t, 20*time.Second, c.Correlation.QuietGuard)
			require.Equal(t, 750*time.Millisecond, c.Correlation.CleanupInterval)
			criteria := c.Matcher.(*matcher).group.Spec().Criteria
			require.Len(t, criteria, 5)
			var values []string
			for _, criterion := range criteria {
				values = append(values, criterion.Value)
			}
			require.ElementsMatch(t, []string{"Alice@example.test", "AA-BB-CC-DD-EE-FF", "010361", "010362", "57086C696E652D41"}, values)
		})
	}
}

func TestOrdinaryRADIUSSettingsRejectExplicitEmptyEnvironmentAndYAMLNull(t *testing.T) {
	for _, name := range []string{
		"port", "username", "mac", "mac-profile", "attribute", "line-profile", "line-id",
		"operator-scope", "profile-revision", "protocol-scope", "transaction-timeout", "quiet-guard", "cleanup-interval",
	} {
		t.Run(name, func(t *testing.T) {
			key, _, env := radiusSettingNames(name)
			cmd, v := setup(t, "radius:\n  "+strings.TrimPrefix(key, "radius.")+": null\n")
			_, err := Resolve(cmd, v)
			require.ErrorContains(t, err, key)

			t.Setenv(env, "")
			cmd, v = setup(t, "")
			_, err = Resolve(cmd, v)
			require.ErrorContains(t, err, key)
		})
	}
}

func TestOrdinaryRADIUSSettingsRejectCoercionAndRedactMalformedValues(t *testing.T) {
	for _, tc := range []struct{ leaf, value string }{
		{"ports", "[1812.0]"}, {"ports", "[]"}, {"ports", "true"},
		{"ports", "[[1812]]"}, {"ports", "[{PRIVATE: 1812}]"},
		{"ports", "'PRIVATE'"}, {"ports", "[+1812, 1813.0]"}, {"ports", "'+1812'"},
		{"username", "true"}, {"operator_scope", "{PRIVATE: value}"},
		{"line_id", "\"PRIVATE\\0\""}, {"attribute", "[10361]"},
		{"cleanup_interval", "'0.0000000001s'"}, {"cleanup_interval", "'" + durationfixture.Overflow() + "'"},
		{"quiet_guard", "'PRIVATE'"}, {"transaction_timeout", "30"},
	} {
		t.Run(tc.leaf+"/"+tc.value, func(t *testing.T) {
			cmd, v := setup(t, "radius:\n  "+tc.leaf+": "+tc.value+"\n")
			_, err := Resolve(cmd, v)
			require.ErrorContains(t, err, "radius."+tc.leaf)
			require.NotContains(t, err.Error(), "PRIVATE")
		})
	}
}

func TestOrdinaryRADIUSDurationFlagReportsTheKeyWithoutInvalidInput(t *testing.T) {
	parent := &cobra.Command{Use: "parent", SilenceErrors: true, SilenceUsage: true}
	command := &cobra.Command{Use: "radius", Run: func(*cobra.Command, []string) {}}
	RegisterFlags(command)
	parent.AddCommand(command)
	parent.SetArgs([]string{"radius", "--radius-transaction-timeout", "PRIVATE"})
	err := parent.Execute()
	require.ErrorContains(t, err, "radius.transaction_timeout")
	require.NotContains(t, err.Error(), "PRIVATE")
}
