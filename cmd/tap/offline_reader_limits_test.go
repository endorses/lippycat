//go:build tap || all

package tap

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapReaderFixture(t *testing.T) (string, *pflag.FlagSet) {
	t.Helper()
	path, flags := tapOfflineFixture(t)
	tapOfflineReaderSettings.RegisterFlags(flags)
	for _, setting := range tapOfflineReaderSettings.Settings() {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	return path, flags
}

func TestTapOfflineReaderLimitsProjectAllProtocolsAndPrecedence(t *testing.T) {
	values := map[string][]uint64{
		"configuration": {65536, 1048576, 16777216, 33554432, 128, 32},
		"environment":   {131072, 2097152, 33554432, 67108864, 256, 64},
		"flag":          {262144, 4194304, 67108864, 134217728, 1024, 128},
	}
	for _, layer := range []string{"default", "configuration", "environment", "flag"} {
		t.Run(layer, func(t *testing.T) {
			path, flags := tapReaderFixture(t)
			require.NoError(t, flags.Set("read-file", path))
			for i, setting := range tapOfflineReaderSettings.Settings() {
				if layer == "default" {
					continue
				}
				if layer == "configuration" {
					viper.Set(setting.Key, values[layer][i])
					continue
				}
				viper.Set(setting.Key, "malformed lower configuration")
				if layer == "environment" {
					t.Setenv(setting.Environment, strconv.FormatUint(values[layer][i], 10))
					continue
				}
				t.Setenv(setting.Environment, "malformed lower environment")
				require.NoError(t, flags.Set(setting.Flag, strconv.FormatUint(values[layer][i], 10)))
			}
			want := capture.DefaultOfflineReaderLimits()
			if layer != "default" {
				v := values[layer]
				want = capture.OfflineReaderLimits{MaxPacketBytes: v[0], MaxRecordBytes: v[1], MaxReaderBytes: v[2], MaxTempBytes: v[3], MaxFiles: uint32(v[4]), MaxInterfaces: uint32(v[5])}
			}
			for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
				cfg, err := tapSourceConfigChecked(processor.Config{}, "udp", protocolcatalog.MustLookup(protocol))
				require.NoError(t, err, protocol)
				require.NotNil(t, cfg.OfflineReaderLimits, protocol)
				require.Equal(t, want, *cfg.OfflineReaderLimits, protocol)
				require.Equal(t, []string{path}, cfg.OfflineFiles, protocol)
			}
		})
	}
}

func TestTapOfflineReaderLimitsRejectBeforeRuntime(t *testing.T) {
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		for _, setting := range tapOfflineReaderSettings.Settings() {
			for _, layer := range []string{"configuration", "environment", "flag"} {
				for _, live := range []bool{false, true} {
					name := protocol + "/" + setting.Flag + "/" + layer
					if live {
						name += "/explicit-live"
					} else {
						name += "/invalid"
					}
					t.Run(name, func(t *testing.T) {
						path, flags := tapReaderFixture(t)
						if !live {
							require.NoError(t, flags.Set("read-file", path))
						}
						before := detector.GetDefaultIfInitialized()
						stores := filepath.Join(t.TempDir(), "not-created")
						viper.Set("tap.events.spool.dir", stores)
						viper.Set("tap.debug_listen", "0.0.0.0:0")
						value := "0"
						if live {
							value = strconv.FormatUint(setting.Default, 10)
						}
						args := []string{}
						switch layer {
						case "configuration":
							if live {
								viper.Set(setting.Key, setting.Default)
							} else {
								viper.Set(setting.Key, 0)
							}
						case "environment":
							t.Setenv(setting.Environment, value)
						case "flag":
							args = []string{"--" + setting.Flag + "=" + value}
						}
						entered := false
						command := &cobra.Command{Use: protocol, SilenceErrors: true, SilenceUsage: true, PersistentPreRunE: TapCmd.PersistentPreRunE, RunE: func(*cobra.Command, []string) error { entered = true; return nil }}
						command.PersistentFlags().AddFlagSet(flags)
						command.SetOut(io.Discard)
						command.SetErr(io.Discard)
						command.SetArgs(args)
						require.ErrorContains(t, command.Execute(), "reader limits")
						require.False(t, entered)
						require.Same(t, before, detector.GetDefaultIfInitialized())
						_, err := os.Stat(stores)
						require.ErrorIs(t, err, os.ErrNotExist)
					})
				}
			}
		}
	}
}

func TestTapOfflineReaderFileCountUsesConfiguredLimit(t *testing.T) {
	for _, test := range []struct {
		count, limit int
		valid        bool
	}{{65, 1024, true}, {1024, 1024, true}, {1025, 1024, false}, {65, 64, false}} {
		t.Run(strconv.Itoa(test.count)+"/"+strconv.Itoa(test.limit), func(t *testing.T) {
			path, flags := tapReaderFixture(t)
			second := filepath.Join(t.TempDir(), "second.pcap")
			require.NoError(t, os.WriteFile(second, nil, 0600))
			files := make([]string, test.count)
			for i := range files {
				files[i] = path
				if i%2 != 0 {
					files[i] = second
				}
				require.NoError(t, flags.Set("read-file", files[i]))
			}
			require.NoError(t, flags.Set("replay-max-files", strconv.Itoa(test.limit)))
			cfg, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			if test.valid {
				require.NoError(t, err)
				require.Equal(t, files, cfg.OfflineFiles)
				require.EqualValues(t, test.limit, cfg.OfflineReaderLimits.MaxFiles)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestTapOfflineReaderFlagDefaultsAndProtocolInheritance(t *testing.T) {
	defaults := map[string]string{
		"replay-max-packet-bytes": "1048576", "replay-max-record-bytes": "16777216",
		"replay-max-reader-bytes": "67108864", "replay-max-temp-bytes": "1073741824",
		"replay-max-files": "1024", "replay-max-interfaces": "4096",
	}
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		command := TapCmd
		if protocol != "generic" {
			var err error
			command, _, err = TapCmd.Find([]string{protocol})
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

// Exercise the projected options through the physical reader as well as command
// validation: many source arguments are sequential, not simultaneous readers.
func TestTapOfflineReaderProjectedFileLimitReadsSequentialArguments(t *testing.T) {
	for _, count := range []int{65, 1024} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			_, flags := tapReaderFixture(t)
			var paths []string
			for index, label := range []string{"first", "second"} {
				path := filepath.Join(t.TempDir(), label+".pcap")
				file, err := os.Create(path)
				require.NoError(t, err)
				writer := pcapgo.NewWriterNanos(file)
				require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
				frame := tapAdmissionPacket(t, "", []byte(label), false).Packet.Data()
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100-int64(index), 0), CaptureLength: len(frame), Length: len(frame)}, frame))
				require.NoError(t, file.Close())
				paths = append(paths, path)
			}
			files := make([]string, count)
			for i := range files {
				files[i] = paths[i%2]
				require.NoError(t, flags.Set("read-file", files[i]))
			}
			for name, value := range map[string]string{"replay-max-files": "1024", "replay-max-packet-bytes": "128", "replay-max-record-bytes": "512", "replay-max-reader-bytes": "2097152", "replay-max-temp-bytes": "4096", "replay-max-interfaces": "2"} {
				require.NoError(t, flags.Set(name, value))
			}
			cfg, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			require.NoError(t, err)
			seen := 0
			require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), cfg.OfflineFiles, "", capture.CaptureOptions{OfflineReaderLimits: cfg.OfflineReaderLimits}, func(_ context.Context, packets <-chan capture.PacketInfo) error {
				for packet := range packets {
					require.Less(t, seen, len(files))
					require.Equal(t, files[seen], packet.SourcePath)
					require.Equal(t, uint32(seen), packet.SourceIndex)
					require.Equal(t, int64(100-seen%2), packet.Packet.Metadata().Timestamp.Unix())
					seen++
				}
				return nil
			}))
			require.Equal(t, count, seen)
		})
	}
}
