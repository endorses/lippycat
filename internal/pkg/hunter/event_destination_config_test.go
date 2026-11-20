//go:build hunter || all

package hunter

import (
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/stretchr/testify/require"
)

func TestExplicitEventAccessCannotOpenIneffectivePersistentState(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, mode := range []destinationaccess.Mode{destinationaccess.Enabled, destinationaccess.Blocked} {
		for _, missing := range []string{"events", "binding", "spool", "processor"} {
			t.Run(string(mode)+"/"+missing, func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "absent")
				cfg := eventFixtureConfig(t, Config{HunterID: "edge", ProcessorAddr: "receiver:55555", ForwardMode: "events", EventSpoolDir: filepath.Join(root, "events"), DiskBufferEnabled: true, DiskBufferDir: filepath.Join(root, "overflow")})
				cfg.EventDestinationAccess = destinationaccess.Intent{Mode: mode, Explicit: true}
				switch missing {
				case "events":
					cfg.ForwardMode = "packets"
					cfg.EventDestination = eventdest.Binding{}
				case "binding":
					cfg.EventDestination = eventdest.Binding{}
					cfg.EventDeliveryProfile = "memory_only"
				case "spool":
					cfg.EventSpoolDir = ""
				case "processor":
					cfg.ProcessorAddr = ""
				}
				h, err := New(cfg)
				require.Nil(t, h)
				require.ErrorContains(t, err, "explicit event destination access requires")
				require.NoDirExists(t, root)
			})
		}
	}
}

func TestLiveEventConstructorCannotBypassReliableDestinationValidation(t *testing.T) {
	for _, profile := range []string{"", "reliable", "RELIABLE", "memory-only", "MEMORY_ONLY", "invalid"} {
		t.Run(profile, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "absent")
			h, err := New(Config{HunterID: "edge", ProcessorAddr: "receiver:55555", ForwardMode: "events", EventDeliveryProfile: profile, EventSpoolDir: filepath.Join(root, "events"), DiskBufferEnabled: true, DiskBufferDir: filepath.Join(root, "overflow")})
			require.Nil(t, h)
			require.Error(t, err)
			require.NoDirExists(t, root)
			if profile == "" || profile == "reliable" {
				require.ErrorContains(t, err, "explicit logical destination")
			} else {
				require.ErrorContains(t, err, "invalid event delivery profile")
			}
		})
	}
}
