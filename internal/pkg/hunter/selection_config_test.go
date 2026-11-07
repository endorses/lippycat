//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/stretchr/testify/require"
)

func TestInvalidCaptureSelectionFailsBeforeProviderAndPersistentState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config Config
		want   string
	}{
		{"empty interface", Config{Interfaces: []string{"eth0", ""}}, "hunter.interfaces"},
		{"invalid UTF8 interface", Config{Interfaces: []string{"\xff"}}, "hunter.interfaces"},
		{"invalid backend", Config{GPUBackend: "SECRET-invalid"}, "hunter.voip_filter.gpu_backend"},
		{"negative batch", Config{GPUBatchSize: -1}, "hunter.voip_filter.gpu_batch_size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "persistent")
			config := tc.config
			config.HunterID, config.ProcessorAddr = "edge", "processor:55555"
			config.FilterPolicy = filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "authority.pem", StateFile: filepath.Join(root, "policy")}
			config.EventSpoolDir = filepath.Join(root, "events")
			config.Packets.Spool.Directory = filepath.Join(root, "packets")
			called := false
			config.CaptureInterfaces = func() []pcaptypes.PcapInterface { called = true; return nil }
			h, err := New(config)
			require.Nil(t, h)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "SECRET")
			require.False(t, called)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestCaptureSelectionKeepsNativeDefaultsAndExactInterfaceIdentity(t *testing.T) {
	config, err := normalizeCaptureSelection(Config{})
	require.NoError(t, err)
	require.Nil(t, config.Interfaces)
	require.Empty(t, config.GPUBackend)
	require.Zero(t, config.GPUBatchSize)
	config, err = normalizeCaptureSelection(Config{Interfaces: []string{"device-a,device-b", " spaced "}, GPUBackend: "cpu-simd", GPUBatchSize: 17})
	require.NoError(t, err)
	require.Equal(t, []string{"device-a", "device-b", " spaced "}, config.Interfaces)
	require.Equal(t, "cpu-simd", config.GPUBackend)
	require.Equal(t, 17, config.GPUBatchSize)
}

func TestLibrarySelectionDefaultAndInvalidPolicyBeforeStores(t *testing.T) {
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555"})
	require.NoError(t, err)
	require.Equal(t, "deny", h.config.NoFilterPolicy)
	require.NoError(t, h.Close())
	dir := filepath.Join(t.TempDir(), "uncreated")
	_, err = New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", NoFilterPolicy: "invalid", ForwardMode: "events", EventSpoolDir: dir})
	require.ErrorContains(t, err, "no_filter_policy")
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist)
}
