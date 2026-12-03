//go:build hunter || all

package hunt

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
)

func registerHunterRepeatPreflight(t *testing.T, f *hunterPreflightFixture) {
	t.Helper()
	var count uint64
	cmdutil.RegisterUint64CountFlag(eventPolicyFlags, &count, hunterOfflinePassesSetting, "", "test replay count")
	f.command.PersistentFlags().AddFlag(eventPolicyFlags.Lookup(hunterOfflinePassesSetting.Flag))
}

func TestHunterReplayCountProjectsEveryProtocolAndPrecedence(t *testing.T) {
	for _, protocol := range []string{"generic", "dns", "tls", "http", "email", "voip", "radius"} {
		for _, layer := range []string{"configuration", "environment", "flag"} {
			t.Run(protocol+"/"+layer, func(t *testing.T) {
				f := newHunterPreflightFixture(t, protocol)
				registerHunterRepeatPreflight(t, f)
				path := filepath.Join(t.TempDir(), "input.pcap")
				require.NoError(t, os.WriteFile(path, nil, 0600))
				setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{path})
				setHunterPreflightLeaf(f.settings, "hunter.forward_mode", "events")
				setHunterPreflightLeaf(f.settings, "hunter.events.delivery_profile", "memory_only")
				setHunterPreflightLeaf(f.settings, hunterVoIPUDPOnlySetting.Key, true)
				setHunterPreflightLeaf(f.settings, hunterOfflinePassesSetting.Key, 2)
				want := uint32(2)
				args := []string{}
				if layer == "environment" {
					t.Setenv(hunterOfflinePassesSetting.Environment, "3")
					want = 3
				}
				if layer == "flag" {
					setHunterPreflightLeaf(f.settings, hunterOfflinePassesSetting.Key, "malformed lower configuration")
					t.Setenv(hunterOfflinePassesSetting.Environment, "malformed lower environment")
					args = []string{"--replay-count=4"}
					want = 4
				}
				f.load(t)
				f.command.SetArgs(args)
				require.NoError(t, f.command.Execute())
				require.Equal(t, 1, f.runtimeEntered)
				require.NotNil(t, f.effective.OfflinePasses)
				require.Equal(t, want, *f.effective.OfflinePasses)
				require.Equal(t, []string{path}, f.effective.OfflineFiles)
				f.assertNoStores(t)
			})
		}
	}
}

func TestHunterReplayIgnoresDottedEnvironmentAtStartup(t *testing.T) {
	for _, mode := range []string{"live", "offline"} {
		t.Run(mode, func(t *testing.T) {
			finite := mode == "offline"
			f := newHunterPreflightFixture(t, "generic")
			registerHunterRepeatPreflight(t, f)
			t.Setenv("HUNTER.OFFLINE.REPEAT_COUNT", "5")
			t.Setenv("HUNTER.OFFLINE.PACE", "true")
			t.Setenv("HUNTER.OFFLINE.FILES", "unused.pcap")
			if finite {
				path := filepath.Join(t.TempDir(), "input.pcap")
				require.NoError(t, os.WriteFile(path, nil, 0600))
				setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{path})
				setHunterPreflightLeaf(f.settings, "hunter.forward_mode", "events")
				setHunterPreflightLeaf(f.settings, "hunter.events.delivery_profile", "memory_only")
				t.Setenv("HUNTER.CAPTURE.SNAPLEN", "128")
			}
			f.load(t)
			viper.AutomaticEnv()
			f.command.SetArgs([]string{})
			require.NoError(t, f.command.Execute())
			require.Equal(t, 1, f.runtimeEntered)
			require.Nil(t, f.effective.OfflinePasses)
			require.False(t, f.effective.OfflinePace)
			require.Equal(t, finite, len(f.effective.OfflineFiles) > 0)
			f.assertNoStores(t)
		})
	}
}

func TestHunterReplayCountRejectsInvalidAndLiveBeforeRuntime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		value     any
		flag, env string
		live      bool
	}{
		{name: "configuration zero", value: 0},
		{name: "configuration fractional", value: 1.5},
		{name: "configuration null", value: nil},
		{name: "environment unlimited", env: "unlimited"},
		{name: "environment overflow", env: "4294967296"},
		{name: "flag zero", flag: "0"},
		{name: "flag negative", flag: "-1"},
		{name: "live configuration", value: 1, live: true},
		{name: "live environment", env: "1", live: true},
		{name: "live flag", flag: "1", live: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHunterPreflightFixture(t, "generic")
			registerHunterRepeatPreflight(t, f)
			if !tc.live {
				path := filepath.Join(t.TempDir(), "input.pcap")
				require.NoError(t, os.WriteFile(path, nil, 0600))
				setHunterPreflightLeaf(f.settings, "hunter.offline.files", []string{path})
				setHunterPreflightLeaf(f.settings, "hunter.forward_mode", "events")
				setHunterPreflightLeaf(f.settings, "hunter.events.delivery_profile", "memory_only")
			}
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "0.0.0.0:0")
			args := []string{}
			switch {
			case tc.flag != "":
				args = []string{"--replay-count=" + tc.flag}
			case tc.env != "":
				t.Setenv(hunterOfflinePassesSetting.Environment, tc.env)
			default:
				setHunterPreflightLeaf(f.settings, hunterOfflinePassesSetting.Key, tc.value)
			}
			f.load(t)
			f.command.SetArgs(args)
			err := f.command.Execute()
			require.Error(t, err)
			if tc.flag != "-1" {
				require.ErrorContains(t, err, "repeat_count")
			}
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}
