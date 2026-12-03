//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRADIUSEventFingerprintUsesEffectiveCapturePolicy(t *testing.T) {
	resolveMatcher := func(user string) radius.ObservationMatcher {
		cmd := &cobra.Command{}
		radiusconfig.RegisterFlags(cmd)
		require.NoError(t, cmd.Flags().Set("radius-username", user))
		c, err := radiusconfig.Resolve(cmd, viper.New())
		require.NoError(t, err)
		return c.Matcher
	}
	base := Config{HunterID: "radius-events", ProcessorAddr: "localhost:55555", ForwardMode: "events", EventDeliveryProfile: "memory_only", RADIUSOnly: true, RADIUSMatcher: resolveMatcher("private-identity"), RADIUSPorts: []uint16{19120}}
	fingerprint := func(c Config) string {
		t.Helper()
		config, _, err := normalizeHunterConstruction(c)
		require.NoError(t, err)
		return (&Hunter{config: config}).eventSessionPolicy("session").AnalysisFingerprint
	}
	initial := fingerprint(base)
	require.Contains(t, initial, "radius-capture-selection-v1:")
	require.NotContains(t, initial, "private-identity")
	same := base
	same.RADIUSPorts = []uint16{1813, 19120, 1812, 19120}
	same.RADIUSScope.OperatorScope, same.RADIUSScope.ProfileRevision = "local", "unconfigured"
	same.RADIUSScope.Epoch[0] = 3
	same.RADIUSCorrelation.Now = time.Now
	same.NoFilterPolicy = "deny"
	require.Equal(t, initial, fingerprint(same))
	for name, change := range map[string]func(*Config){
		"ports":                func(c *Config) { c.RADIUSPorts = nil },
		"BPF":                  func(c *Config) { c.BPFFilter = "udp dst port 1812" },
		"empty policy":         func(c *Config) { c.NoFilterPolicy = "allow" },
		"operator":             func(c *Config) { c.RADIUSScope.OperatorScope = "second" },
		"revision":             func(c *Config) { c.RADIUSScope.ProfileRevision = "v2" },
		"username":             func(c *Config) { c.RADIUSMatcher = resolveMatcher("different-identity") },
		"unrestricted":         func(c *Config) { c.RADIUSMatcher = nil },
		"association lifetime": func(c *Config) { c.RADIUSCorrelation.Lifetime = 20 * time.Second },
		"association bound":    func(c *Config) { c.RADIUSCorrelation.MaxPerKey = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			change(&changed)
			require.NotEqual(t, initial, fingerprint(changed))
		})
	}
	opaque := base
	opaque.RADIUSMatcher = &ApplicationFilter{}
	_, _, err := normalizeHunterConstruction(opaque)
	require.ErrorContains(t, err, "no stable selection digest")
	opaque.RADIUSOnly = false
	_, _, err = normalizeHunterConstruction(opaque)
	require.NoError(t, err)
	generic := base
	generic.RADIUSOnly = false
	before := fingerprint(generic)
	generic.RADIUSMatcher, generic.RADIUSPorts = nil, nil
	require.Equal(t, before, fingerprint(generic))
}

func TestRADIUSEventRecoveryRefusesLegacyPendingPolicy(t *testing.T) {
	cfg := eventFixtureConfig(t, Config{HunterID: "radius-edge", ProcessorAddr: "localhost:55555", ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: t.TempDir(), BPFFilter: radius.CaptureBPF(19120), RADIUSPorts: []uint16{19120}, NoFilterPolicy: "allow"})
	old, err := New(cfg) // Dedicated RADIUS used the generic event policy before this revision.
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, old.Close()) })
	old.ctx = context.Background()
	require.NoError(t, old.initializeEventForwarding())
	batch := retainHunterAccessEvent(t, old)
	policy, ok := old.eventSpool.SessionPolicy()
	require.True(t, ok)
	closeDNSEventPipeline(t, old)

	cfg.RADIUSOnly = true
	next, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, next.Close()) })
	next.ctx = context.Background()
	require.ErrorContains(t, next.initializeEventForwarding(), "pending records use policy")
	spool, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: cfg.EventSpoolDir}))
	require.NoError(t, err)
	oldPolicy, ok := spool.SessionPolicy()
	require.True(t, ok)
	require.Equal(t, policy, oldPolicy)
	retained := spool.Batches()
	require.Len(t, retained, 1)
	require.True(t, proto.Equal(batch, retained[0]))
	require.NoError(t, spool.Ack(cfg.HunterID, policy.ProducerSessionID, 1))
	require.NoError(t, spool.Close())
	require.NoError(t, next.initializeEventForwarding())
	defer closeDNSEventPipeline(t, next)
	replacement, ok := next.eventSpool.SessionPolicy()
	require.True(t, ok)
	require.NotEqual(t, policy.AnalysisFingerprint, replacement.AnalysisFingerprint)
	require.NotEqual(t, policy.ProducerSessionID, replacement.ProducerSessionID)
}
