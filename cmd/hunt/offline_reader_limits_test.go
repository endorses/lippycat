//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func hunterReaderFixture(t *testing.T, protocol string) (*hunterPreflightFixture, string) {
	t.Helper()
	f := newHunterPreflightFixture(t, protocol)
	hunterOfflineReaderSettings.RegisterFlags(eventPolicyFlags)
	f.command.PersistentFlags().AddFlagSet(eventPolicyFlags)
	for _, setting := range hunterOfflineReaderSettings.Settings() {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	path := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	setHunterPreflightLeaf(f.settings, "hunter.forward_mode", "events")
	setHunterPreflightLeaf(f.settings, "hunter.events.delivery_profile", "memory_only")
	setHunterPreflightLeaf(f.settings, hunterVoIPUDPOnlySetting.Key, true)
	return f, path
}

func TestHunterOfflineReaderLimitsProjectAllProtocolsAndPrecedence(t *testing.T) {
	values := map[string][]uint64{
		"configuration": {65536, 1048576, 16777216, 33554432, 128, 32},
		"environment":   {131072, 2097152, 33554432, 67108864, 256, 64},
		"flag":          {262144, 4194304, 67108864, 134217728, 1024, 128},
	}
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		for _, layer := range []string{"default", "configuration", "environment", "flag"} {
			t.Run(protocol+"/"+layer, func(t *testing.T) {
				f, path := hunterReaderFixture(t, protocol)
				setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{path})
				args := []string{}
				settings := hunterOfflineReaderSettings.Settings()
				for i, setting := range settings {
					if layer == "default" {
						continue
					}
					if layer == "configuration" {
						setHunterPreflightLeaf(f.settings, setting.Key, values[layer][i])
						continue
					}
					setHunterPreflightLeaf(f.settings, setting.Key, "malformed lower configuration")
					if layer == "environment" {
						t.Setenv(setting.Environment, strconv.FormatUint(values[layer][i], 10))
						continue
					}
					t.Setenv(setting.Environment, "malformed lower environment")
					args = append(args, "--"+setting.Flag+"="+strconv.FormatUint(values[layer][i], 10))
				}
				f.load(t)
				f.command.SetArgs(args)
				require.NoError(t, f.command.Execute())
				want := capture.DefaultOfflineReaderLimits()
				if layer != "default" {
					v := values[layer]
					want = capture.OfflineReaderLimits{MaxPacketBytes: v[0], MaxRecordBytes: v[1], MaxReaderBytes: v[2], MaxTempBytes: v[3], MaxFiles: uint32(v[4]), MaxInterfaces: uint32(v[5])}
				}
				require.NotNil(t, f.effective.OfflineReaderLimits)
				require.Equal(t, want, *f.effective.OfflineReaderLimits)
				require.Equal(t, []string{path}, f.effective.OfflineFiles)
				require.Equal(t, 1, f.runtimeEntered)
				f.assertNoStores(t)
			})
		}
	}
}

func TestHunterOfflineReaderLimitsRejectBeforeRuntime(t *testing.T) {
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		for _, setting := range hunterOfflineReaderSettings.Settings() {
			for _, layer := range []string{"configuration", "environment", "flag"} {
				for _, live := range []bool{false, true} {
					name := protocol + "/" + setting.Flag + "/" + layer
					if live {
						name += "/explicit-live"
					} else {
						name += "/invalid"
					}
					t.Run(name, func(t *testing.T) {
						f, path := hunterReaderFixture(t, protocol)
						if !live {
							setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{path})
						}
						setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "0.0.0.0:0")
						value := "0"
						if live {
							value = strconv.FormatUint(setting.Default, 10)
						}
						args := []string{}
						switch layer {
						case "configuration":
							if live {
								setHunterPreflightLeaf(f.settings, setting.Key, setting.Default)
							} else {
								setHunterPreflightLeaf(f.settings, setting.Key, 0)
							}
						case "environment":
							t.Setenv(setting.Environment, value)
						case "flag":
							args = []string{"--" + setting.Flag + "=" + value}
						}
						f.load(t)
						f.command.SetArgs(args)
						require.ErrorContains(t, f.command.Execute(), "reader limits")
						require.Zero(t, f.runtimeEntered)
						f.assertNoStores(t)
					})
				}
			}
		}
	}
}

func TestHunterOfflineReaderFileCountUsesConfiguredLimit(t *testing.T) {
	for _, test := range []struct {
		count, limit int
		valid        bool
	}{{65, 1024, true}, {1024, 1024, true}, {1025, 1024, false}, {65, 64, false}} {
		t.Run(strconv.Itoa(test.count)+"/"+strconv.Itoa(test.limit), func(t *testing.T) {
			f, path := hunterReaderFixture(t, "generic")
			second := filepath.Join(t.TempDir(), "second.pcap")
			require.NoError(t, os.WriteFile(second, nil, 0600))
			files := make([]string, test.count)
			for i := range files {
				files[i] = path
				if i%2 != 0 {
					files[i] = second
				}
			}
			setHunterPreflightLeaf(f.settings, "hunter.offline.files", files)
			f.load(t)
			f.command.SetArgs([]string{"--replay-max-files=" + strconv.Itoa(test.limit)})
			err := f.command.Execute()
			if test.valid {
				require.NoError(t, err)
				require.Equal(t, files, f.effective.OfflineFiles)
				require.EqualValues(t, test.limit, f.effective.OfflineReaderLimits.MaxFiles)
			} else {
				require.Error(t, err)
				require.Zero(t, f.runtimeEntered)
			}
			f.assertNoStores(t)
		})
	}
}

func TestHunterOfflineReaderProtocolInheritance(t *testing.T) {
	defaults := map[string]string{
		"replay-max-packet-bytes": "1048576", "replay-max-record-bytes": "16777216",
		"replay-max-reader-bytes": "67108864", "replay-max-temp-bytes": "1073741824",
		"replay-max-files": "1024", "replay-max-interfaces": "4096",
	}
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		command := HuntCmd
		if protocol != "generic" {
			var err error
			command, _, err = HuntCmd.Find([]string{protocol})
			require.NoError(t, err)
		}
		for name, want := range defaults {
			flag := command.PersistentFlags().Lookup(name)
			if flag == nil {
				flag = command.InheritedFlags().Lookup(name)
			}
			require.NotNil(t, flag, protocol+"/"+name)
			require.Equal(t, want, flag.DefValue, protocol+"/"+name)
		}
	}
}
