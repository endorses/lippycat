//go:build hunter || all

package hunt

import (
	"context"
	"maps"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type hunterMediaAdmissionKey struct{}
type hunterMediaAdmissionCandidate struct{ config *mediaadmission.Config }

func prepareHunterMediaAdmission(cmd *cobra.Command) error {
	clearHunterMediaAdmission(cmd)
	config, err := resolveHunterMediaAdmission(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, hunterMediaAdmissionKey{}, &hunterMediaAdmissionCandidate{config: &config}))
	return nil
}

func clearHunterMediaAdmission(cmd *cobra.Command) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(hunterMediaAdmissionKey{}).(*hunterMediaAdmissionCandidate); ok {
			candidate.config = nil
		}
	}
}

func hunterMediaAdmissionConfig(cmd *cobra.Command) (mediaadmission.Config, error) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(hunterMediaAdmissionKey{}).(*hunterMediaAdmissionCandidate); ok && candidate.config != nil {
			config := *candidate.config
			candidate.config = nil
			config.InterfaceDomains = maps.Clone(config.InterfaceDomains)
			return config, nil
		}
	}
	return resolveHunterMediaAdmission(cmd)
}

func resolveHunterMediaAdmission(cmd *cobra.Command) (mediaadmission.Config, error) {
	config, err := cmdutil.ReadMediaAdmissionConfig(viper.GetViper(), "hunter.voip.rtp_ebpf", cmd.Flags())
	if err != nil {
		return config, err
	}
	return config, admissionintegration.ValidateConfig(config)
}
