//go:build tap || all

package tap

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapRuntimeJoinsFiniteProcessorResult(t *testing.T) {
	previousSettings := *viper.GetViper()
	viper.Reset()
	settings := previousSettings.AllSettings()
	if tapSettings, ok := settings["tap"].(map[string]any); ok {
		delete(tapSettings, "offline") // An omitted StringArray default is not an explicit selection.
	}
	for key, value := range settings {
		viper.SetDefault(key, value)
	}
	viper.Set("tap.no_filter_policy", "allow")
	t.Cleanup(func() { *viper.GetViper() = previousSettings })
	flag := TapCmd.PersistentFlags().Lookup("no-filter-policy")
	previous, changed := flag.Value.String(), flag.Changed
	require.NoError(t, flag.Value.Set("allow"))
	flag.Changed = true
	t.Cleanup(func() { require.NoError(t, flag.Value.Set(previous)); flag.Changed = changed })
	for _, malformed := range []bool{false, true} {
		name := "normal EOF"
		if malformed {
			name = "source fault"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "finite.pcap")
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriter(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			if malformed {
				for _, word := range []uint32{100, 0, 60, 60} {
					require.NoError(t, binary.Write(file, binary.LittleEndian, word))
				}
				_, err = file.Write([]byte{0, 1})
				require.NoError(t, err)
			}
			require.NoError(t, file.Close())
			policy := eventconfig.Default()
			passes := uint32(3)
			config := processor.Config{ProcessorID: "finite-tap", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), EventAnalysis: &policy, GracefulShutdownTimeout: time.Second}
			runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("generic"), tapRuntimeHooks{ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
				c.Interfaces = nil
				c.OfflineFiles = []string{path}
				c.OfflinePasses = &passes
				c.Snaplen = 0
				c.BatchSize = 1
				c.BufferSize = 4
			}})
			require.NoError(t, err)
			created, started, closed, rearmed := 0, 0, 0, 0
			runtime.rearmSource = func(*source.LocalSource) error { rearmed++; return nil }
			runtime.capturePass = func(ctx context.Context) (tapCapturePass, error) {
				require.Equal(t, created, closed, "previous native pass must join before replacement")
				created++
				return tapCapturePass{Start: func() { started++ }, Close: func() error {
					require.ErrorIs(t, ctx.Err(), context.Canceled)
					closed++
					return nil
				}}, nil
			}
			t.Cleanup(runtime.appFilter.Close)
			t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = runtime.runWithContext(ctx, "finite test tap", config)
			require.NoError(t, ctx.Err(), "finite completion must not require external cancellation")
			if malformed {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				require.False(t, errors.Is(err, context.Canceled))
			} else {
				require.NoError(t, err)
			}
			wantPasses := int(passes)
			if malformed {
				wantPasses = 1
			}
			require.Equal(t, wantPasses, created)
			require.Equal(t, created, started)
			require.Equal(t, created-1, rearmed)
			require.Equal(t, created, closed, "return joins every installed native pass")
			require.False(t, runtime.localSource.IsStarted(), "return joins the capture owner")
		})
	}
}
