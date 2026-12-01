//go:build tap || all

package tap

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	tapForwardModeSetting = cmdutil.StringSetting{
		Key: "tap.forward_mode", Flag: "forward-mode", Default: "packets",
		Environment: "LIPPYCAT_TAP_FORWARD_MODE", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventDeliverySetting = cmdutil.StringSetting{
		Key: "tap.events.delivery_profile", Flag: "event-delivery-profile", Default: "reliable",
		Environment: "LIPPYCAT_TAP_EVENTS_DELIVERY_PROFILE", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventExhaustionSetting = cmdutil.StringSetting{
		Key: "tap.events.spool.exhaustion_policy", Flag: "event-spool-exhaustion-policy", Default: "drop_oldest",
		Environment: "LIPPYCAT_TAP_EVENTS_SPOOL_EXHAUSTION_POLICY", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventSpoolDirSetting = cmdutil.StringSetting{
		Key: "tap.events.spool.dir", Flag: "event-spool-dir", Default: "/var/tmp/lippycat-tap-event-spool",
		Environment: "LIPPYCAT_TAP_EVENTS_SPOOL_DIR", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventIngressProfileSetting = cmdutil.StringSetting{
		Key: "tap.events.ingress.profile", Flag: "event-ingress-profile", Default: "memory-only",
		Environment: "LIPPYCAT_TAP_EVENTS_INGRESS_PROFILE", EnvironmentPrefix: "LIPPYCAT",
	}
	tapEventWALDirSetting = cmdutil.StringSetting{
		Key: "tap.events.ingress.wal_dir", Flag: "event-ingress-wal-dir",
		Environment: "LIPPYCAT_TAP_EVENTS_INGRESS_WAL_DIR", EnvironmentPrefix: "LIPPYCAT",
	}
)

type tapEventTransportSettings struct {
	mode, delivery, exhaustion       string
	spoolDir, ingressProfile, walDir string
	fallback                         bool
}

func resolveTapEventChoice(setting cmdutil.StringSetting, normalize func(string) (string, error), allowed string) (string, error) {
	text, err := setting.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return "", err
	}
	// The shared normalizers supply hunter defaults for empty input. Tap rejects
	// an explicitly empty choice; StringSetting already supplies omitted defaults.
	value, err := normalize(text)
	if text == "" || err != nil {
		return "", fmt.Errorf("%s must be %s", setting.Key, allowed)
	}
	return value, nil
}

func resolveTapEventTransportSettings() (tapEventTransportSettings, error) {
	var choices tapEventTransportSettings
	var err error
	choices.mode, err = resolveTapEventChoice(tapForwardModeSetting, hunterconfig.NormalizeForwardMode, "packets or events")
	if err != nil {
		return choices, err
	}
	choices.delivery, err = resolveTapEventChoice(tapEventDeliverySetting, hunterconfig.NormalizeEventDeliveryProfile, "reliable or memory-only")
	if err != nil {
		return choices, err
	}
	choices.exhaustion, err = resolveTapEventChoice(tapEventExhaustionSetting, hunterconfig.NormalizeEventSpoolExhaustionPolicy, "drop_oldest or drop_new")
	if err != nil {
		return choices, err
	}
	choices.fallback, err = resolveTapEventFallback(choices.mode)
	if err != nil {
		return choices, err
	}
	choices.spoolDir, err = tapEventSpoolDirSetting.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return choices, err
	}
	choices.ingressProfile, err = resolveTapEventChoice(tapEventIngressProfileSetting, hunterconfig.NormalizeEventDeliveryProfile, "reliable or memory-only")
	if err != nil {
		return choices, err
	}
	choices.walDir, err = tapEventWALDirSetting.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return choices, err
	}
	if choices.ingressProfile == "reliable" && choices.walDir == "" {
		return choices, fmt.Errorf("%s: reliable event ingress requires --event-ingress-wal-dir", tapEventWALDirSetting.Key)
	}
	if choices.mode == "events" && choices.delivery == "reliable" && choices.spoolDir == "" {
		return choices, fmt.Errorf("%s: reliable upstream event delivery requires a non-empty event spool directory", tapEventSpoolDirSetting.Key)
	}
	return choices, nil
}

func (c tapEventTransportSettings) validateRouterDirectory(config *processor.Config) error {
	if c.mode == "events" && c.spoolDir == "" && (config.UpstreamAddr != "" || len(config.UpstreamProcessors) != 0) {
		return fmt.Errorf("%s: upstream event forwarding requires a non-empty event spool directory", tapEventSpoolDirSetting.Key)
	}
	return nil
}

func (c tapEventTransportSettings) applyUpstream(config *processor.Config) {
	config.UpstreamEventSpoolDirectory = c.spoolDir
	config.UpstreamForwardMode = c.mode
	config.UpstreamEventDeliveryProfile = c.delivery
	config.UpstreamEventSpoolExhaustionPolicy = c.exhaustion
	config.UpstreamEventFallbackToPackets = c.fallback
}

type tapEventChoicesKey struct{}

func prepareTapEventTransport(cmd *cobra.Command) error {
	choices, err := resolveTapEventTransportSettings()
	if err != nil {
		return err
	}
	if err := validateEventAccessIntent(cmd, choices); err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapEventChoicesKey{}, choices))
	return nil
}

func tapPreparedEventTransport(cmd *cobra.Command) *tapEventTransportSettings {
	if ctx := cmd.Context(); ctx != nil {
		if choices, ok := ctx.Value(tapEventChoicesKey{}).(tapEventTransportSettings); ok {
			return &choices
		}
	}
	return nil
}
