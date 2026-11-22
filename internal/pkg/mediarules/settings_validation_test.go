package mediarules

import (
	"testing"
	"time"
	"unsafe"

	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/stretchr/testify/require"
)

func TestSettingsValidateDisabledBoundsAndPreserveDefaults(t *testing.T) {
	defaults, err := (Settings{}).Normalize()
	require.NoError(t, err)
	require.Equal(t, Settings{RuleTTL: 30 * time.Second, MaxLifetime: 5 * time.Minute,
		MaxRules: 10000, MaxBytes: 32 << 20, MaxEndpoints: 40000, MaxEndpointsPerRule: 32,
		MaxSubscribers: 256, SubscriptionBuffer: 64, MaxMessageBytes: 1 << 20,
		MaxSnapshotBytes: 32 << 20}, defaults)
	for name, edit := range map[string]func(*Settings){
		"rule ttl":               func(s *Settings) { s.RuleTTL = -1 },
		"max lifetime":           func(s *Settings) { s.MaxLifetime = -1 },
		"max rules":              func(s *Settings) { s.MaxRules = -1 },
		"max bytes":              func(s *Settings) { s.MaxBytes = -1 },
		"max endpoints":          func(s *Settings) { s.MaxEndpoints = -1 },
		"max endpoints per rule": func(s *Settings) { s.MaxEndpointsPerRule = -1 },
		"max subscribers":        func(s *Settings) { s.MaxSubscribers = -1 },
		"subscription buffer":    func(s *Settings) { s.SubscriptionBuffer = -1 },
		"message bytes":          func(s *Settings) { s.MaxMessageBytes = -1 },
		"snapshot bytes":         func(s *Settings) { s.MaxSnapshotBytes = -1 },
		"clock uncertainty":      func(s *Settings) { s.ClockUncertainty = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			settings := Settings{}
			edit(&settings)
			_, err := settings.Normalize()
			require.Error(t, err)
		})
	}
}

func TestMediaSubscriptionBufferChecksBothChannelTypes(t *testing.T) {
	maximumInt := int(^uint(0) >> 1)
	coreMaximum := maximumInt / int(unsafe.Sizeof(core.Change{}))
	mediaMaximum := maximumInt / int(unsafe.Sizeof(Change{}))
	maximum := min(coreMaximum, mediaMaximum)
	for _, capacity := range []int{1, 64, maximum} {
		require.NoError(t, validateSubscriptionBuffer(capacity))
		settings, err := (Settings{SubscriptionBuffer: capacity}).Normalize()
		require.NoError(t, err)
		require.Equal(t, capacity, settings.SubscriptionBuffer)
	}
	for _, capacity := range []int{coreMaximum + 1, mediaMaximum + 1, maximumInt} {
		_, err := (Settings{SubscriptionBuffer: capacity}).Normalize()
		require.ErrorIs(t, err, ErrInvalid)
		config, _ := testConfig()
		config.SubscriptionBuffer = capacity
		store, err := New(config)
		require.ErrorIs(t, err, ErrInvalid)
		require.Nil(t, store)
	}
}

func TestWrappedMediaSubscriptionRefusesUnrepresentableProjection(t *testing.T) {
	config, _ := testConfig()
	store, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	before := store.Status()
	config.SubscriptionBuffer = int(^uint(0) >> 1)
	wrapped := Wrap(store.Core(), config)
	sub, err := wrapped.Subscribe()
	require.ErrorIs(t, err, ErrInvalid)
	require.Nil(t, sub)
	require.Equal(t, before, store.Status(), "invalid wrapper cannot register a subscriber or change shared diagnostics")
}
