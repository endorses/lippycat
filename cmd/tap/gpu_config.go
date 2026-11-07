//go:build tap || all

package tap

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/viper"
)

func resolveTapGPUConfig(protocol protocolcatalog.Spec) (GPUConfig, error) {
	selection, err := cmdutil.ResolveGPUSelection(viper.GetViper(), filterStoreFlags, "tap")
	if err != nil {
		return GPUConfig{}, err
	}
	explicit := cmdutil.GPUSelectionExplicit(viper.GetViper(), filterStoreFlags, "tap")
	if explicit && !protocol.Hunter.UseGPUConfig {
		return GPUConfig{}, fmt.Errorf("tap.voip_filter settings are unsupported by the selected protocol")
	}
	if !consumesGPUConfig && !explicit {
		return GPUConfig{}, nil
	}
	return GPUConfig(selection), nil
}

func resolveTapInterfaces() ([]string, error) {
	names, err := (cmdutil.StringListSetting{Key: "tap.interfaces", Flag: "interface", Environment: "LIPPYCAT_TAP_INTERFACES", Default: interfaces}).Resolve(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return nil, err
	}
	names, err = capture.NormalizeLiveInterfaceNames(names)
	if err != nil {
		return nil, fmt.Errorf("tap.interfaces: %w", err)
	}
	return names, nil
}
