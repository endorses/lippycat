//go:build processor || tap || all

package processor

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/stretchr/testify/require"
)

func TestEventDestinationValidationPrecedesProcessorState(t *testing.T) {
	binding := eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: strings.Repeat("ab", 32)}
	for _, c := range []Config{
		{EventIngressProfile: "reliable"},
		{EventDestinationID: "receiver"},
		{EventDestinationID: "récepteur", TLSEnabled: true, TLSClientAuth: true},
		{UpstreamAddr: "receiver:55555", UpstreamForwardMode: "events", UpstreamEventDeliveryProfile: "reliable"},
		{UpstreamAddr: "receiver:55555", UpstreamForwardMode: "events", UpstreamEventDestination: binding},
		{UpstreamAddr: "receiver:55555", UpstreamForwardMode: "events", UpstreamEventDestination: binding, UpstreamEventFallbackToPackets: true, TLSEnabled: true, TLSCertFile: "cert", TLSKeyFile: "key"},
	} {
		root := filepath.Join(t.TempDir(), "absent")
		c.FilterFile = filepath.Join(root, "filters.yaml")
		c.EventIngressWALDirectory = filepath.Join(root, "wal")
		c.UpstreamEventSpoolDirectory = filepath.Join(root, "spool")
		p, err := New(c)
		require.Error(t, err)
		require.Nil(t, p)
		require.NoDirExists(t, root)
	}
}

func TestExplicitEventAccessRequiresEffectiveBoundPersistentUpstream(t *testing.T) {
	binding := eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: strings.Repeat("ab", 32)}
	valid := Config{UpstreamAddr: "receiver:55555", UpstreamForwardMode: "events", UpstreamEventDestination: binding, UpstreamEventSpoolDirectory: "/unused", TLSEnabled: true, TLSCertFile: "cert", TLSKeyFile: "key", UpstreamEventDestinationAccess: destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}}
	require.NoError(t, ValidateEventDestinationConfig(valid))
	for _, mutate := range []func(*Config){
		func(c *Config) { c.UpstreamAddr = "" },
		func(c *Config) { c.UpstreamForwardMode = "packets" },
		func(c *Config) { c.UpstreamEventDestination = eventdest.Binding{} },
		func(c *Config) { c.UpstreamEventSpoolDirectory = "" },
		func(c *Config) {
			c.UpstreamEventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked}
		},
	} {
		c := valid
		mutate(&c)
		root := filepath.Join(t.TempDir(), "absent")
		c.FilterFile = filepath.Join(root, "filters.yaml")
		c.EventIngressWALDirectory = filepath.Join(root, "wal")
		p, err := New(c)
		require.Error(t, err)
		require.Nil(t, p)
		require.NoDirExists(t, root)
	}
}
