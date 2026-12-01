//go:build tap || all

package tap

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapDetectionPreflight(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			t.Run("CLI malformed", func(t *testing.T) {
				require.ErrorContains(t, cmd.ParseFlags([]string{"--detect=1"}), tapDetectionSetting.Key)
			})
			for _, test := range []struct {
				name      string
				yaml      string
				env       *string
				flag      string
				want      bool
				wantError bool
			}{
				{name: "default", want: true},
				{name: "file false", yaml: "  enable_detection: false\n"},
				{name: "file malformed", yaml: "  enable_detection: 1\n", wantError: true},
				{name: "file null", yaml: "  enable_detection: null\n", wantError: true},
				{name: "environment false overrides file", yaml: "  enable_detection: true\n", env: new("FaLsE")},
				{name: "environment empty", env: new(""), wantError: true},
				{name: "environment malformed", env: new("1"), wantError: true},
				{name: "CLI false overrides environment", env: new("true"), flag: "false"},
				{name: "CLI true overrides environment", env: new("false"), flag: "true", want: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					previousViper, previousFlags, previousContext := *viper.GetViper(), filterStoreFlags, cmd.Context()
					*viper.GetViper() = *viper.New()
					filterStoreFlags = TapCmd.PersistentFlags()
					detect := filterStoreFlags.Lookup(tapDetectionSetting.Flag)
					previousValue, previousChanged := detect.Value.String(), detect.Changed
					t.Cleanup(func() {
						*viper.GetViper(), filterStoreFlags = previousViper, previousFlags
						cmd.SetContext(previousContext)
						require.NoError(t, detect.Value.Set(previousValue))
						detect.Changed = previousChanged
					})
					t.Setenv("LIPPYCAT_PRODUCTION", "false")
					t.Setenv("LC_PPROF_ADDR", "")
					t.Setenv(tapDetectionSetting.Environment, "")
					require.NoError(t, os.Unsetenv(tapDetectionSetting.Environment))
					if test.env != nil {
						t.Setenv(tapDetectionSetting.Environment, *test.env)
					}
					if test.flag != "" {
						require.NoError(t, filterStoreFlags.Set(tapDetectionSetting.Flag, test.flag))
					}

					yaml := "tap:\n  insecure: true\n" + test.yaml
					if test.wantError {
						yaml += "  debug_listen: '0.0.0.0:0'\n"
					}
					path := filepath.Join(t.TempDir(), "tap.yaml")
					require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
					require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
					err := TapCmd.PersistentPreRunE(cmd, nil)
					if test.wantError {
						require.ErrorContains(t, err, tapDetectionSetting.Key)
						return
					}
					require.NoError(t, err)
					t.Setenv(tapDetectionSetting.Environment, "changed")
					actual, err := tapDetectionCommandConfig(cmd)
					require.NoError(t, err)
					require.Equal(t, test.want, actual)
				})
			}
		})
	}
}

func TestTapDetectionRuntime(t *testing.T) {
	const child = "tap-detection-child"
	if i := slices.Index(os.Args, "--"); i >= 0 && i+1 < len(os.Args) && os.Args[i+1] == child {
		TapCmd.SetArgs(os.Args[i+2:])
		require.NoError(t, TapCmd.Execute())
		return
	}

	input := filepath.Join(t.TempDir(), "empty.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	const query = "native-detection.test"
	dnsInput := filepath.Join(t.TempDir(), "dns.pcap")
	tapNativeDNSInput(t, dnsInput, true, tapNativeDNSMessage(t, query))

	for _, profile := range []string{"tap", "voip", "dns", "http", "tls", "email", "radius"} {
		t.Run(profile, func(t *testing.T) {
			for _, test := range []struct {
				name, flag string
				enabled    bool
			}{
				{name: "environment off"},
				{name: "bare shorthand on", flag: "-d", enabled: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					dir := t.TempDir()
					filterDir := filepath.Join(dir, "filters")
					require.NoError(t, os.Mkdir(filterDir, 0700))

					args := []string{"-test.run=^TestTapDetectionRuntime$", "--", child}
					if profile != "tap" {
						args = append(args, profile)
					}
					if profile == "voip" {
						args = append(args, "--per-call-pcap=false")
					}
					if test.flag != "" {
						args = append(args, test.flag)
					}
					replayInput := input
					if profile == "dns" {
						replayInput = dnsInput
						args = append(args, "--dns-port=15353", "--log-dir="+dir, "--log-streams=dns", "--log-format=json")
					}
					args = append(args, "--read-file="+replayInput, "--auto-rotate-pcap=false", "--filter-file="+filepath.Join(filterDir, "filters.yaml"),
						"--no-filter-policy=allow", "--listen=127.0.0.1:0", "--insecure")
					ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
					defer cancel()
					command := exec.CommandContext(ctx, os.Args[0], args...)
					command.Dir = dir
					command.Env = append(command.Environ(), "LIPPYCAT_PRODUCTION=false", "LC_PPROF_ADDR=", tapDetectionSetting.Environment+"=false")
					output, err := command.CombinedOutput()
					require.NoError(t, err, "%s", output)
					const enabled = "Protocol detection enabled on processor"
					if test.enabled {
						require.Contains(t, string(output), enabled)
					} else {
						require.NotContains(t, string(output), enabled)
					}
					if profile == "dns" {
						dnsLog, err := os.ReadFile(filepath.Join(dir, "dns.log"))
						require.NoError(t, err)
						require.Contains(t, string(dnsLog), query)
					}
				})
			}
		})
	}
}
