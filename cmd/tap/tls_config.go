//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	tapTLSPortsSetting   = cmdutil.StringSetting{Key: "tap.tls.ports", Flag: "tls-port", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_TLS_PORTS", Default: "443"}
	tapTLSSNISetting     = cmdutil.StringSetting{Key: "tap.tls.sni_pattern", Flag: "sni", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_TLS_SNI_PATTERN"}
	tapTLSSNIFileSetting = cmdutil.StringSetting{Key: "tap.tls.sni_file", Flag: "sni-file", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_TLS_SNI_FILE"}
)

// tapTLSConfig owns detached command settings; it never publishes TLS globals.
type tapTLSConfig struct {
	Ports               []int
	SNIPattern, SNIFile string
	Selectors           tls.ContentFilterConfig
	Native              tls.PacketProcessorConfig
	publishClientHello  func(tls.ClientHelloCompletion)
}

type tapTLSConfigKey struct{}

// prepareTapTLSCommand snapshots file selectors once, before debug/runtime setup.
// The run path consumes that same immutable selection instead of rereading files.
func prepareTapTLSCommand(cmd *cobra.Command) error {
	c, err := resolveTapTLSConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	c, err = c.loadSelectors()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapTLSConfigKey{}, c))
	return nil
}

func tapTLSCommandConfig(cmd *cobra.Command) (tapTLSConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if c, ok := ctx.Value(tapTLSConfigKey{}).(tapTLSConfig); ok {
			return c, nil
		}
	}
	c, err := resolveTapTLSConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return c, err
	}
	return c.loadSelectors()
}

// resolveTapTLSConfig checks all scalar settings and native limits before any
// selector file is opened. Empty local settings intentionally disable that
// source; empty ports remain invalid rather than falling back to a default.
func resolveTapTLSConfig(v *viper.Viper, flags *pflag.FlagSet) (tapTLSConfig, error) {
	var c tapTLSConfig
	text, err := tapTLSPortsSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.Ports, err = parseTapTLSPorts(text)
	if err != nil {
		return c, err
	}
	c.SNIPattern, err = tapTLSSNISetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.SNIFile, err = tapTLSSNIFileSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	if c.SNIPattern != "" {
		c.Selectors.SNIPatterns = []string{c.SNIPattern}
	}
	if err := c.Selectors.Validate(); err != nil {
		return tapTLSConfig{}, fmt.Errorf("invalid %s: %w", tapTLSSNISetting.Key, err)
	}
	retention, err := eventconfig.ResolveReassembly(v)
	if err != nil {
		return tapTLSConfig{}, err
	}
	ports := make([]uint16, len(c.Ports))
	for i, port := range c.Ports {
		ports[i] = uint16(port)
	}
	c.Native = tls.PacketProcessorConfig{MaxBytes: retention.MaxRetainedBytes, MaxSessions: eventanalysis.DefaultMaxConnections, MaxAge: eventanalysis.DefaultConnectionIdleTimeout, MaxApplicationBytes: eventanalysis.MaxReassembledApplicationBytes, Ports: ports}
	if err := c.Native.Validate(); err != nil {
		return tapTLSConfig{}, err
	}
	return c, nil
}

func (c tapTLSConfig) loadSelectors() (tapTLSConfig, error) {
	c.Ports = slices.Clone(c.Ports)
	c.Native.Ports = slices.Clone(c.Native.Ports)
	c.Selectors.SNIPatterns = slices.Clone(c.Selectors.SNIPatterns)
	if c.SNIFile != "" {
		patterns, err := tls.LoadSNIPatternsFromFile(c.SNIFile)
		if err != nil {
			return tapTLSConfig{}, fmt.Errorf("load %s: %w", tapTLSSNIFileSetting.Key, err)
		}
		c.Selectors.SNIPatterns = append(c.Selectors.SNIPatterns, patterns...)
		if len(patterns) == 0 {
			return tapTLSConfig{}, fmt.Errorf("%s must contain at least one SNI selector", tapTLSSNIFileSetting.Key)
		}
	}
	if err := c.Selectors.Validate(); err != nil {
		return tapTLSConfig{}, fmt.Errorf("invalid tap TLS selectors: %w", err)
	}
	return c, nil
}

func parseTapTLSPorts(text string) ([]int, error) {
	invalid := func() ([]int, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", tapTLSPortsSetting.Key)
	}
	count := strings.Count(text, ",") + 1
	if count > 65535 {
		return invalid()
	}
	ports := make([]int, 0, count)
	seen := make(map[int]bool, count)
	for {
		part, rest, more := strings.Cut(text, ",")
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 || seen[int(port)] {
			return invalid()
		}
		ports = append(ports, int(port))
		seen[int(port)] = true
		if !more {
			break
		}
		text = rest
	}
	return ports, nil
}
