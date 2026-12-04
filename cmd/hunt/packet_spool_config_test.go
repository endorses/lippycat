//go:build hunter || all

package hunt

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const hunterPacketSpoolPrefix = "hunter.packets.spool."

var hunterPacketSpoolResourceNames = []string{"max_bytes", "max_record_bytes", "max_read_bytes", "max_age", "max_records", "max_loss_ranges"}

func resolveHunterPacketSpoolResources(v *viper.Viper, profile string) (packetspool.Config, error) {
	limits, err := hunterconfig.ResolvePacketSpoolResources(v, "packets", profile)
	return limits.Effective, err
}

func packetSpoolFixture(t *testing.T) *viper.Viper {
	t.Helper()
	for _, name := range hunterPacketSpoolResourceNames {
		env := "LIPPYCAT_HUNTER_PACKETS_SPOOL_" + strings.ToUpper(name)
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	return viper.New()
}
func TestHunterPacketSpoolDefaultsZerosAndBounds(t *testing.T) {
	v := packetSpoolFixture(t)
	defaults, err := resolveHunterPacketSpoolResources(v, "reliable")
	require.NoError(t, err)
	require.Zero(t, defaults.MaxBytes)
	require.Zero(t, defaults.MaxAge)
	require.Equal(t, uint64(4<<20), defaults.MaxRecordBytes)
	require.Equal(t, uint64(16<<20), defaults.MaxReadBytes)
	require.Equal(t, 4096, defaults.MaxRecords)
	require.Equal(t, 4096, defaults.MaxLossRanges)
	loadEventSpoolAgeYAML(t, v, "hunter:\n  packets:\n    spool:\n      max_bytes: 0\n      max_age: 0\n      max_record_bytes: 0\n      max_read_bytes: 0\n      max_records: 0\n      max_loss_ranges: 0\n")
	zero, err := resolveHunterPacketSpoolResources(v, "reliable")
	require.NoError(t, err)
	require.Equal(t, defaults, zero)
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_BYTES", fmt.Sprint(uint64(math.MaxUint64)))
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORD_BYTES", fmt.Sprint(32<<20))
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_READ_BYTES", fmt.Sprint(128<<20))
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORDS", "65536")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_LOSS_RANGES", "65536")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_AGE", "9223372036854775807ns")
	limits, err := resolveHunterPacketSpoolResources(v, "reliable")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), limits.MaxBytes)
	require.Equal(t, 65536, limits.MaxRecords)
	require.Equal(t, time.Duration(math.MaxInt64), limits.MaxAge)
	for _, tt := range []struct{ name, value string }{
		{"max_record_bytes", fmt.Sprint(32<<20 + 1)}, {"max_read_bytes", fmt.Sprint(128<<20 + 1)}, {"max_read_bytes", "1"}, {"max_records", "65537"}, {"max_loss_ranges", "65537"},
	} {
		t.Run(tt.name+tt.value, func(t *testing.T) {
			t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_"+strings.ToUpper(tt.name), tt.value)
			_, err := resolveHunterPacketSpoolResources(v, "reliable")
			require.Error(t, err)
		})
	}
}

func TestHunterPacketSpoolRejectsMalformedAndHigherOverrides(t *testing.T) {
	for _, name := range hunterPacketSpoolResourceNames {
		for _, raw := range []string{"null", "false", "true", "-1", "0.5", "[]", "{}", `""`, `"PRIVATE-invalid"`, `" 1"`, `"0x8"`} {
			t.Run(name+raw, func(t *testing.T) {
				v := packetSpoolFixture(t)
				loadEventSpoolAgeYAML(t, v, "packets:\n  spool:\n    "+name+": "+raw+"\n")
				_, err := resolveHunterPacketSpoolResources(v, "reliable")
				require.ErrorContains(t, err, hunterPacketSpoolPrefix+name)
				require.NotContains(t, err.Error(), "PRIVATE")
				t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_"+strings.ToUpper(name), "0")
				_, err = resolveHunterPacketSpoolResources(v, "reliable")
				require.NoError(t, err, "canonical zero overrides malformed file leaf")
			})
		}
	}
	for _, name := range hunterPacketSpoolResourceNames {
		for _, raw := range []string{"", "false", "-1", "0.5", " 1", "1 ", "18446744073709551616", "PRIVATE-invalid"} {
			t.Run("env/"+name+raw, func(t *testing.T) {
				v := packetSpoolFixture(t)
				t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_"+strings.ToUpper(name), raw)
				_, err := resolveHunterPacketSpoolResources(v, "reliable")
				require.ErrorContains(t, err, hunterPacketSpoolPrefix+name)
				require.NotContains(t, err.Error(), "PRIVATE")
			})
		}
	}
	for _, yaml := range []string{"hunter: null", "packets:\n  spool: null", "packets:\n  spool: []", "packets:\n  spool: PRIVATE-invalid"} {
		t.Run(yaml, func(t *testing.T) {
			v := packetSpoolFixture(t)
			loadEventSpoolAgeYAML(t, v, yaml)
			_, err := resolveHunterPacketSpoolResources(v, "reliable")
			require.ErrorContains(t, err, "hunter.packets.spool")
			require.NotContains(t, err.Error(), "PRIVATE")
		})
	}
}

func TestHunterPacketSpoolAgeZeroAndRepresentability(t *testing.T) {
	for _, raw := range []string{"0", `"0s"`, `"0.0s"`, `"+0s"`, `"1h2m3s"`} {
		t.Run(raw, func(t *testing.T) {
			v := packetSpoolFixture(t)
			loadEventSpoolAgeYAML(t, v, "packets:\n  spool:\n    max_age: "+raw)
			_, err := resolveHunterPacketSpoolResources(v, "reliable")
			require.NoError(t, err)
		})
	}
	for _, raw := range []string{"1", "0.0", `"-0s"`, `"-0.5ns"`, `"+0.5ns"`, `"0.5ns"`, `"` + durationfixture.Overflow() + `"`} {
		t.Run(raw, func(t *testing.T) {
			v := packetSpoolFixture(t)
			loadEventSpoolAgeYAML(t, v, "packets:\n  spool:\n    max_age: "+raw)
			_, err := resolveHunterPacketSpoolResources(v, "reliable")
			require.ErrorContains(t, err, "hunter.packets.spool.max_age")
		})
	}
}

func TestHunterPacketSpoolExplicitInapplicableEvenZero(t *testing.T) {
	v := packetSpoolFixture(t)
	got, err := resolveHunterPacketSpoolResources(v, "best_effort")
	require.NoError(t, err)
	require.Equal(t, packetspool.Config{}, got)
	for _, name := range hunterPacketSpoolResourceNames {
		t.Run(name, func(t *testing.T) {
			v := packetSpoolFixture(t)
			loadEventSpoolAgeYAML(t, v, "packets:\n  spool:\n    "+name+": 0")
			_, err := resolveHunterPacketSpoolResources(v, "best_effort")
			require.ErrorContains(t, err, "require reliable")
			v = packetSpoolFixture(t)
			t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_"+strings.ToUpper(name), "0")
			_, err = resolveHunterPacketSpoolResources(v, "best_effort")
			require.ErrorContains(t, err, "require reliable")
		})
	}
}

const reliablePacketSpoolYAML = "hunter:\n  packets:\n    delivery_profile: reliable\n    destination_id: receiver\n    trusted_cert: /not-opened/receipt.pem\n    spool:\n      dir: /not-opened/raw\n      protection: private\n"

func TestHunterPacketSpoolCheckedBuilderUsesSelectedSnapshot(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	v := packetSpoolFixture(t)
	*viper.GetViper() = *v
	eventPolicyFlags = pflag.NewFlagSet("packets", pflag.ContinueOnError)
	path := loadEventSpoolAgeYAML(t, viper.GetViper(), reliablePacketSpoolYAML+"      max_bytes: 42\n      max_age: 2m\n      max_records: 3\n")
	require.NoError(t, os.WriteFile(path, []byte("hunter: PRIVATE-replacement"), 0600))
	for _, name := range []string{"generic", "dns", "tls", "http", "email", "radius", "voip"} {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec(name, ""))
		require.NoError(t, err, name)
		require.Equal(t, uint64(42), config.Packets.Spool.MaxBytes)
		require.Equal(t, 2*time.Minute, config.Packets.Spool.MaxAge)
		require.Equal(t, 3, config.Packets.Spool.MaxRecords)
	}
	require.Equal(t, 42, viper.Get("hunter.packets.spool.max_bytes"), "resolution must preserve native selected input")
	// A valid environment override must remove the malformed lower representation
	// from weak decoding, rather than allowing it to reject or overwrite selection.
	loadEventSpoolAgeYAML(t, viper.GetViper(), reliablePacketSpoolYAML+"      max_bytes: {PRIVATE: invalid}\n")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_BYTES", "0")
	config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.NoError(t, err)
	require.Zero(t, config.Packets.Spool.MaxBytes)
}

func TestHunterPacketSpoolRejectsBeforeDebugAndResourceKeyLoading(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	v := packetSpoolFixture(t)
	*viper.GetViper() = *v
	eventPolicyFlags = pflag.NewFlagSet("packets", pflag.ContinueOnError)
	root := filepath.Join(t.TempDir(), "not-created")
	loadEventSpoolAgeYAML(t, viper.GetViper(), strings.ReplaceAll(reliablePacketSpoolYAML, "/not-opened", root)+"      max_records: 65537\n  debug_listen: 0.0.0.0:0\n")
	err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
	require.ErrorContains(t, err, "spool")
	require.NotContains(t, err.Error(), "debug")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
	// The pure resource boundary rejects limits before receipt/key loading.
	// Hunter.New separately preserves transport-security validation priority.
	_, err = (packetforwarding.Config{DeliveryProfile: "reliable", DestinationID: "receiver", TrustedCert: filepath.Join(root, "receipt.pem"), Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(root, "raw"), Protection: "encrypted", MaxRecords: 65537}}).SpoolConfig("edge")
	require.ErrorContains(t, err, "spool")
	require.NotContains(t, err.Error(), "receipt.pem")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestHunterPacketSpoolReportMatchesCheckedFlagCandidate(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	*viper.GetViper() = *packetSpoolFixture(t)
	v := viper.GetViper()
	eventPolicyFlags = pflag.NewFlagSet("packets", pflag.ContinueOnError)
	eventPolicyFlags.String("packet-delivery-profile", "best-effort", "")
	eventPolicyFlags.String("forward-mode", "packets", "")
	loadEventSpoolAgeYAML(t, v, reliablePacketSpoolYAML+"      max_record_bytes: 20971520\n      max_age: 3s\n")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", "best_effort")
	t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
	t.Setenv("LIPPYCAT_HUNTER_PACKETS_SPOOL_MAX_RECORDS", "19")
	require.NoError(t, eventPolicyFlags.Parse([]string{"--packet-delivery-profile=RELIABLE", "--forward-mode=PACKETS"}))
	config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.NoError(t, err)
	resources, err := hunterconfig.Resolve(v, eventPolicyFlags)
	require.NoError(t, err)
	report, err := resources.Report("live")
	require.NoError(t, err)
	spool := config.Packets.Spool
	values := map[string]any{
		"max_bytes": spool.MaxBytes, "max_record_bytes": spool.MaxRecordBytes, "max_read_bytes": spool.MaxReadBytes,
		"max_age": int64(spool.MaxAge), "max_records": spool.MaxRecords, "max_loss_ranges": spool.MaxLossRanges,
	}
	for _, row := range report.Resources {
		if name, found := strings.CutPrefix(row.Key, hunterPacketSpoolPrefix); found {
			require.Equal(t, "active", row.Status)
			require.Equal(t, values[name], row.Effective, row.Key)
			delete(values, name)
		}
	}
	require.Empty(t, values)
}
