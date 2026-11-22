//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/stretchr/testify/require"
)

func TestHunterMediaRulesPreflightBeforeResourcesEvenDisabled(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, enabled := range []bool{false, true} {
		for _, capacity := range []int{-1, int(^uint(0) >> 1)} {
			root := filepath.Join(t.TempDir(), "unopened")
			config := Config{HunterID: "preflight", ProcessorAddr: "processor:55555",
				DiskBufferEnabled: true, DiskBufferDir: root,
				MediaRules: mediarules.Settings{Enabled: enabled, SubscriptionBuffer: capacity},
				CaptureInterfaces: func() []pcaptypes.PcapInterface {
					t.Fatal("invalid settings reached live interface provider")
					return nil
				}}
			h, err := New(config)
			require.ErrorContains(t, err, "hunter.voip.media_rules")
			require.Nil(t, h)
			_, err = os.Stat(root)
			require.True(t, os.IsNotExist(err))
		}
	}
}

func TestHunterMediaRulesPreflightPreservesSourceAndSecurityPriority(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, edit := range []func(*Config){
		func(c *Config) { c.OfflineFiles = []string{""} },
		func(c *Config) { c.APIKey = "requires-tls" },
	} {
		config := Config{HunterID: "preflight", ProcessorAddr: "processor:55555"}
		edit(&config)
		_, _, original := normalizeHunterConstruction(config)
		require.Error(t, original)
		config.MediaRules.SubscriptionBuffer = -1
		_, _, err := normalizeHunterConstruction(config)
		require.EqualError(t, err, original.Error())
	}
}

func TestHunterMediaRulesPreflightPreservesPolicyEnablement(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	config := mediaRulesPreflightProcessorConfig()
	normalized, _, err := normalizeHunterConstruction(config)
	require.NoError(t, err)
	require.False(t, normalized.MediaRules.Enabled, "existing policy setup owns implicit enablement")
	require.Equal(t, "processor", normalized.VoIPMediaPolicy)
	expected, err := config.MediaRules.Normalize()
	require.NoError(t, err)
	require.Equal(t, expected, normalized.MediaRules)
}

func mediaRulesPreflightProcessorConfig() Config {
	return Config{HunterID: "preflight", ProcessorAddr: "processor:55555", VoIPMode: true,
		VoIPMediaPolicy: "processor", MediaRules: mediarules.Settings{ProcessorID: "receiver"},
		TLSEnabled: true, TLSCertFile: "../../../test/testcerts/hunter-cert.pem",
		TLSKeyFile: "../../../test/testcerts/hunter-key.pem"}
}

func TestHunterMediaRulesPreflightCrossFieldsBeforePreparation(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, test := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"enabled non-VoIP", func(c *Config) { c.VoIPMode = false; c.MediaRules.Enabled = true }, "VoIP capture mode"},
		{"implicit non-VoIP", func(c *Config) { c.VoIPMode = false }, "VoIP capture mode"},
		{"enabled local", func(c *Config) { c.MediaRules.Enabled = true; c.VoIPMediaPolicy = "local" }, "media-policy processor"},
		{"missing issuer", func(c *Config) { c.MediaRules.ProcessorID = "" }, "processor_id"},
		{"insecure", func(c *Config) { c.TLSEnabled = false; c.TLSCertFile = ""; c.TLSKeyFile = "" }, "verified mutual TLS"},
		{"skip verification", func(c *Config) { c.TLSSkipVerify = true }, "verified mutual TLS"},
		{"missing certificate", func(c *Config) { c.TLSCertFile = ""; c.TLSKeyFile = "" }, "verified mutual TLS"},
		{"missing key", func(c *Config) { c.TLSKeyFile = "" }, "verified mutual TLS"},
		{"invalid signalling policy", func(c *Config) { c.VoIPSignallingPolicy = "invalid" }, "signalling policy"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := mediaRulesPreflightProcessorConfig()
			test.edit(&config)
			original := config
			require.ErrorContains(t, ValidateMediaRuleConfig(config), test.want)
			require.Equal(t, original, config, "pure validation must not alter enablement or defaults")
			before, setup, run := false, false, false
			err := RunConfigured(t.Context(), config, Preparation{
				BeforeNew: func(context.Context, context.Context, *Config) (func() error, error) {
					before = true
					return nil, nil
				},
				Setup: func(context.Context, context.Context, *Hunter) (func() error, error) {
					setup = true
					return nil, nil
				},
				Run: func(context.Context, *Hunter) error { run = true; return nil },
			})
			require.Error(t, err)
			require.False(t, before, "invalid configuration reached resourceful command preconstruction")
			require.False(t, setup)
			require.False(t, run)
			h := &Hunter{config: config}
			require.ErrorContains(t, h.configureMediaRules(), test.want, "runtime repeats the same pure checks")
			require.Nil(t, h.mediaRules)
		})
	}
}

func TestHunterMediaRulesPreflightValidImplicitEnablementStaysRuntimeOwned(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	config := mediaRulesPreflightProcessorConfig()
	require.NoError(t, ValidateMediaRuleConfig(config))
	require.False(t, config.MediaRules.Enabled)
	var prepared, enabled, configured bool
	err := RunConfigured(t.Context(), config, Preparation{
		BeforeNew: func(_ context.Context, _ context.Context, candidate *Config) (func() error, error) {
			prepared = true
			enabled = candidate.MediaRules.Enabled
			return nil, nil
		},
		Setup: func(_ context.Context, _ context.Context, h *Hunter) (func() error, error) {
			configured = h.config.MediaRules.Enabled && h.mediaRules != nil
			return nil, nil
		},
		Run: func(context.Context, *Hunter) error { return nil },
	})
	require.NoError(t, err)
	require.True(t, prepared)
	require.False(t, enabled, "preflight cannot implicitly enable another owner's policy")
	require.True(t, configured, "runtime retains processor-policy implicit enablement")
}
