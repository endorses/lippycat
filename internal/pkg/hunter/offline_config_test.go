//go:build hunter || all

package hunter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

func offlineHunterConfigFixture(t *testing.T) Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	return Config{OfflineFiles: []string{path}, Packets: packetforwarding.Config{
		DeliveryProfile: "RELIABLE", DestinationID: "processor", TrustedCert: "not-opened.pem",
		Spool: packetforwarding.SpoolConfig{Directory: "not-opened", Protection: "private"},
	}}
}

func TestHunterFiniteConfigClonesPathsAndNormalizesProfile(t *testing.T) {
	config := offlineHunterConfigFixture(t)
	original := config.OfflineFiles[0]
	config.OfflineFiles = append(config.OfflineFiles, original)
	normalized, err := normalizeOfflineHunterConfig(config)
	require.NoError(t, err)
	config.OfflineFiles[0] = "caller-mutated"
	require.Equal(t, []string{original, original}, normalized.OfflineFiles, "argument order and duplicate inputs survive normalization")
	require.Equal(t, "reliable", normalized.Packets.DeliveryProfile)
	require.Equal(t, "receiver", normalized.Packets.AckScope)
}

func TestBestEffortFileProfileKeepsTransportOptionsExplicit(t *testing.T) {
	config := offlineHunterConfigFixture(t)
	config.Packets = packetforwarding.Config{DeliveryProfile: "best-effort"}
	config.TLSEnabled = true
	config.TLSCertFile, config.TLSKeyFile = "cert.pem", "key.pem"
	normalized, err := normalizeOfflineHunterConfig(config)
	require.NoError(t, err)
	require.Equal(t, "best_effort", normalized.Packets.DeliveryProfile)
	require.Empty(t, normalized.Packets.AckScope)
	require.Empty(t, normalized.Packets.Spool.Directory)
	for _, scenario := range []struct {
		name string
		edit func(*Config)
		err  string
	}{
		{"unverified TLS", func(c *Config) { c.TLSSkipVerify = true }, "verified mutual TLS"},
		{"missing client key", func(c *Config) { c.TLSKeyFile = "" }, "verified mutual TLS"},
		{"disk overflow", func(c *Config) { c.DiskBufferEnabled = true }, "disk overflow"},
		{"durable spool", func(c *Config) { c.Packets.Spool.Directory = "must-not-open" }, "require reliable packet delivery"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			candidate := config
			scenario.edit(&candidate)
			_, err := normalizeOfflineHunterConfig(candidate)
			require.ErrorContains(t, err, scenario.err)
		})
	}
}

func TestHunterFinitePassCountIsPositiveOfflineAndImmutable(t *testing.T) {
	config := offlineHunterConfigFixture(t)
	count := uint32(3)
	config.OfflinePasses = &count
	normalized, err := normalizeOfflineHunterConfig(config)
	require.NoError(t, err)
	count = 9
	require.EqualValues(t, 3, *normalized.OfflinePasses)
	count = 0
	_, err = normalizeOfflineHunterConfig(config)
	require.ErrorContains(t, err, "positive count")
	count = 1
	config.OfflineFiles = nil
	_, err = normalizeOfflineHunterConfig(config)
	require.ErrorContains(t, err, "offline files")
}

func TestHunterFiniteConfigRefusalPrecedesStoresAndLiveBackends(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Config)
	}{
		{"interfaces", func(c *Config) { c.Interfaces = []string{"any"} }},
		{"provider", func(c *Config) {
			c.CaptureInterfaces = func() []pcaptypes.PcapInterface { t.Fatal("live provider opened"); return nil }
		}},
		{"media admission", func(c *Config) { c.MediaAdmission = &admissionintegration.Session{} }},
		{"snaplen", func(c *Config) { c.Snaplen = 65535 }},
		{"kernel buffer", func(c *Config) { value := 0; c.KernelBufferBytes = &value }},
		{"promiscuous", func(c *Config) { value := false; c.Promiscuous = &value }},
		{"empty path", func(c *Config) { c.OfflineFiles = []string{""} }},
		{"missing", func(c *Config) { c.OfflineFiles[0] += ".missing" }},
		{"directory", func(c *Config) { c.OfflineFiles = []string{t.TempDir()} }},
		{"too many", func(c *Config) { c.OfflineFiles = make([]string, capture.DefaultOfflineMaxFiles+1) }},
		{"best effort", func(c *Config) { c.Packets = packetforwarding.Config{} }},
		{"events", func(c *Config) { c.ForwardMode = "events" }},
		{"fallback", func(c *Config) { c.EventFallbackToPackets = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := offlineHunterConfigFixture(t)
			root := filepath.Join(t.TempDir(), "must-not-exist")
			config.Packets.Spool.Directory = filepath.Join(root, "raw")
			config.EventSpoolDir = filepath.Join(root, "events")
			test.edit(&config)
			h, err := New(config)
			require.Nil(t, h)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "hunter ID is required")
			_, statErr := os.Stat(root)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestReliableFragmentedTCPReplayDoesNotSwitchPreparedV1(t *testing.T) {
	spool := finiteCompletionSpool(t, packetspool.DropNew)
	require.NoError(t, spool.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
	before := spool.Status()
	h := &Hunter{config: Config{PreserveFragmentedTCPOriginals: true}}
	err := h.prepareReliableFragmentedTCPReplay(spool)
	require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, spool.OfflineTCPOriginalsVersion())
	require.Equal(t, before, spool.Status())
}

func TestReliableFragmentedTCPSpoolDoesNotActivateLiveCapture(t *testing.T) {
	const version = packetwire.OfflineTCPFragmentOriginalsVersion
	spool := finiteCompletionSpool(t, packetspool.DropNew)
	require.NoError(t, spool.PrepareOfflineTCPOriginals(version))
	h := &Hunter{}
	require.ErrorIs(t, h.prepareReliableFragmentedTCPReplay(spool), packetwire.ErrOfflineTCPOriginalsUnsupported)
	id := spool.Identity()
	require.NoError(t, spool.SealForRetirement(t.Context(), id, 0))
	require.NoError(t, h.prepareReliableFragmentedTCPReplay(spool))
	require.False(t, h.PreserveFragmentedTCPOriginals(), "retirement recovery must not enable new capture")
	require.Equal(t, version, spool.OfflineTCPOriginalsVersion())
}

func TestReliableLiveFragmentedTCPDoesNotSwitchPreparedV1(t *testing.T) {
	spool := finiteCompletionSpool(t, packetspool.DropNew)
	require.NoError(t, spool.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
	before := spool.Status()
	h := &Hunter{config: Config{PreserveFragmentedTCPOriginals: true}}
	err := h.prepareReliableLiveFragmentedTCP(spool)
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	require.Equal(t, packetwire.LiveTCPOriginalsVersion, spool.LiveTCPOriginalsVersion())
	require.Equal(t, before, spool.Status())
}

func TestReliableLiveFragmentedTCPAdoptsOnlyUnmixedCapture(t *testing.T) {
	const version = packetwire.LiveTCPFragmentOriginalsVersion
	spool := finiteCompletionSpool(t, packetspool.DropNew)
	require.NoError(t, spool.PrepareLiveTCPOriginals(version))
	h := &Hunter{config: Config{OfflineFiles: []string{"must-not-read.pcap"}}}
	require.ErrorIs(t, h.prepareReliableLiveFragmentedTCP(spool), packetwire.ErrLiveTCPOriginalsUnsupported)
	require.False(t, h.PreserveFragmentedTCPOriginals())

	h = &Hunter{
		config: Config{
			VoIPMode: true, TLSEnabled: true, TLSCertFile: "source.pem", TLSKeyFile: "source.key",
			Packets: packetforwarding.Config{DeliveryProfile: "reliable"},
		},
		captureManager: huntercapture.New(huntercapture.Config{
			HunterID: "edge", ReassembleIPFragments: true, FragmentApplicationPolicy: func() uint64 { return 1 },
		}, t.Context()),
	}
	require.NoError(t, h.prepareReliableLiveFragmentedTCP(spool))
	require.True(t, h.PreserveFragmentedTCPOriginals())
	require.True(t, h.PreserveLiveTCPOriginals())
	require.False(t, h.PreserveTCPOriginals())
	require.NoError(t, h.captureManager.PrepareBuffer())
	t.Cleanup(h.captureManager.StopAdmission)
	require.Equal(t, version, spool.LiveTCPOriginalsVersion())
	require.Zero(t, spool.OfflineProvenanceVersion())
}
