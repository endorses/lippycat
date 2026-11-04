//go:build hunter || all

package hunt

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func offlineAdmissionCommandFixture(t *testing.T, enabled bool) *cobra.Command {
	t.Helper()
	v, flags, path := hunterFilesFixture(t)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	require.NoError(t, flags.Set("read-file", path))
	require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
	require.NoError(t, flags.Set("debug-listen", "invalid debug address"))
	require.NoError(t, flags.Set("tls-cert", "missing-client-certificate.pem"))
	require.NoError(t, flags.Set("tls-key", "missing-client-key.pem"))
	for key, value := range map[string]string{
		"hunter.processor_addr": "processor:55555", "hunter.packets.destination_id": "processor",
		"hunter.packets.trusted_cert": "receipt.pem", "hunter.packets.spool.dir": "unused-spool", "hunter.packets.spool.protection": "private",
	} {
		viper.Set(key, value)
	}
	cmd := &cobra.Command{Use: "voip"}
	cmd.Flags().Bool("rtp-ebpf", false, "")
	require.NoError(t, viper.BindPFlag(hunterOfflineAdmissionEnabled.Key, cmd.Flags().Lookup("rtp-ebpf")))
	value := "false"
	if enabled {
		value = "true"
	}
	require.NoError(t, cmd.Flags().Set("rtp-ebpf", value))
	return cmd
}

func TestHunterOfflineChildAdmissionTrueOverridesFalseBeforeEffects(t *testing.T) {
	for _, source := range []string{"environment", "yaml"} {
		t.Run(source, func(t *testing.T) {
			cmd := offlineAdmissionCommandFixture(t, true)
			if source == "environment" {
				t.Setenv(hunterOfflineAdmissionEnabled.Environment, "false")
			} else {
				loadEventSpoolAgeYAML(t, viper.GetViper(), "hunter:\n  voip:\n    rtp_ebpf:\n      enabled: false\n")
			}
			require.Nil(t, eventPolicyFlags.Lookup("rtp-ebpf"), "the shared persistent set lacks child flags")
			for _, run := range []func() error{
				func() error { return HuntCmd.PersistentPreRunE(cmd, nil) },
				func() error { return runVoIPHunt(cmd, nil) },
			} {
				err := run()
				require.ErrorContains(t, err, "offline.files does not support enabled RTP eBPF admission")
				require.NotContains(t, err.Error(), "debug")
				require.NotContains(t, err.Error(), "certificate")
			}
			require.Nil(t, eventPolicyFlags.Lookup("rtp-ebpf"), "scoped flag selection must not mutate global flag membership")
		})
	}
}

func TestHunterOfflineChildAdmissionFalseOverridesTrueAtBothResolutions(t *testing.T) {
	cmd := offlineAdmissionCommandFixture(t, false)
	t.Setenv(hunterOfflineAdmissionEnabled.Environment, "true")
	for range 2 {
		common, err := resolveHunterCommonConfig(viper.GetViper(), hunterCommandFlags(cmd))
		require.NoError(t, err)
		require.Len(t, common.OfflineFiles, 1)
	}
	admission, err := cmdutil.ReadMediaAdmissionConfig(viper.GetViper(), "hunter.voip.rtp_ebpf")
	require.NoError(t, err)
	require.False(t, admission.Enabled, "later backend configuration sees the explicit child flag too")
	err = HuntCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, "certificate", "source preflight reaches the later transport validation")
	require.NotContains(t, err.Error(), "RTP eBPF")
	err = runVoIPHunt(cmd, nil)
	require.ErrorContains(t, err, "certificate", "runtime common resolution also accepts the disabled backend")
	require.NotContains(t, err.Error(), "RTP eBPF")
	require.Nil(t, eventPolicyFlags.Lookup("rtp-ebpf"))
}
