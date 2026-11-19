//go:build processor || tap || all

package processor

import (
	"path/filepath"
	"strings"
	"testing"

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
