//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	tapHTTPPortsSetting       = tapHTTPTextSetting("ports", "http-port", "80,8080,8000,3000,8888")
	tapHTTPCaptureBodySetting = cmdutil.BoolSetting{Key: "tap.http.capture_body", Flag: "capture-body", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_HTTP_CAPTURE_BODY"}
	tapHTTPBodySizeSetting    = cmdutil.CountSetting{Key: "tap.http.max_body_size", Flag: "max-body-size", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_HTTP_MAX_BODY_SIZE", Default: 65536}
	tapHTTPBufferBytesSetting = cmdutil.CountSetting{Key: "tap.http.buffer_bytes", Flag: "http-buffer-bytes", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_HTTP_BUFFER_BYTES", Default: 64 << 20}
	tapHTTPMaxSessionsSetting = cmdutil.CountSetting{Key: "tap.http.max_sessions", Flag: "http-max-sessions", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_HTTP_MAX_SESSIONS", Default: 1000}
	tapHTTPHeaderBytesSetting = cmdutil.CountSetting{Key: "tap.http.max_header_bytes", Flag: "http-max-header-bytes", EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_HTTP_MAX_HEADER_BYTES", Default: http.DefaultMaxHTTPHeaderBytes}
)

func tapHTTPTextSetting(leaf, flag, fallback string) cmdutil.StringSetting {
	return cmdutil.StringSetting{Key: "tap.http." + leaf, Flag: flag, EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_HTTP_" + strings.ToUpper(leaf), Default: fallback}
}

type tapHTTPConfig struct {
	publishRequest                                                       func(http.RequestCompletion, bool)
	Ports                                                                []int
	CaptureBody                                                          bool
	MaxBodySize, BufferBytes, MaxSessions, MaxHeaderBytes                int
	Content                                                              http.ContentFilterConfig
	HostsFile, PathsFile, UserAgentsFile, ContentTypesFile, KeywordsFile string
}
type tapHTTPConfigKey struct{}

func prepareTapHTTPCommand(cmd *cobra.Command) error {
	c, err := resolveTapHTTPConfig(viper.GetViper(), cmd.Flags())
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
	cmd.SetContext(context.WithValue(ctx, tapHTTPConfigKey{}, c))
	return nil
}
func tapHTTPCommandConfig(cmd *cobra.Command) (tapHTTPConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if c, ok := ctx.Value(tapHTTPConfigKey{}).(tapHTTPConfig); ok {
			return c, nil
		}
	}
	c, err := resolveTapHTTPConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return c, err
	}
	return c.loadSelectors()
}

// Resolution is side-effect free; files are read only after every scalar,
// framing relationship and unsupported mode has been checked.
func resolveTapHTTPConfig(v *viper.Viper, flags *pflag.FlagSet) (tapHTTPConfig, error) {
	var c tapHTTPConfig
	for _, leaf := range []string{"tls_keylog", "tls_keylog_pipe"} {
		setting := tapHTTPTextSetting(leaf, strings.ReplaceAll(leaf, "_", "-"), "")
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		if value != "" {
			return c, fmt.Errorf("%s: HTTPS content mode is unsupported by HTTP tap; matched-session decryption and authorized key delivery are not implemented", setting.Key)
		}
	}
	text, err := tapHTTPPortsSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	// The TLS command uses the same strict decimal-port syntax.
	c.Ports, err = parseTapTLSPorts(text)
	if err != nil {
		return c, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", tapHTTPPortsSetting.Key)
	}
	c.CaptureBody, err = tapHTTPCaptureBodySetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	for _, item := range []struct {
		setting cmdutil.CountSetting
		target  *int
	}{
		{tapHTTPBodySizeSetting, &c.MaxBodySize}, {tapHTTPBufferBytesSetting, &c.BufferBytes}, {tapHTTPMaxSessionsSetting, &c.MaxSessions}, {tapHTTPHeaderBytesSetting, &c.MaxHeaderBytes},
	} {
		*item.target, err = item.setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		if *item.target <= 0 {
			return c, fmt.Errorf("%s must be positive", item.setting.Key)
		}
	}
	for _, field := range []struct {
		leaf, flag string
		target     *[]string
		list       bool
	}{
		{"host_pattern", "host", &c.Content.HostPatterns, false}, {"path_pattern", "path", &c.Content.URLPatterns, false},
		{"methods", "method", &c.Content.Methods, true}, {"status_codes", "status", &c.Content.StatusCodes, true},
		{"user_agent_pattern", "user-agent", &c.Content.UserAgentPatterns, false}, {"content_type_pattern", "content-type", &c.Content.ContentTypePatterns, false},
	} {
		setting := tapHTTPTextSetting(field.leaf, field.flag, "")
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		if value == "" {
			continue
		}
		values := []string{value}
		if field.list {
			values = strings.Split(value, ",")
		}
		for _, part := range values {
			part = strings.TrimSpace(part)
			if part == "" || !utf8.ValidString(part) || strings.ContainsFunc(part, unicode.IsControl) {
				return c, fmt.Errorf("%s requires nonempty text without control characters", setting.Key)
			}
			if field.leaf == "methods" {
				if strings.ContainsFunc(part, func(r rune) bool {
					return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r))
				}) {
					return c, fmt.Errorf("%s requires HTTP method tokens", setting.Key)
				}
				part = strings.ToUpper(part)
			}
			if field.leaf == "status_codes" && !validTapHTTPStatus(part) {
				return c, fmt.Errorf("%s requires status codes from 100 through 599, class patterns or ordered ranges", setting.Key)
			}
			*field.target = append(*field.target, strings.Clone(part))
		}
	}
	for _, field := range []struct {
		leaf, flag string
		target     *string
	}{
		{"hosts_file", "hosts-file", &c.HostsFile}, {"paths_file", "paths-file", &c.PathsFile}, {"user_agents_file", "user-agents-file", &c.UserAgentsFile}, {"content_types_file", "content-types-file", &c.ContentTypesFile}, {"keywords_file", "keywords-file", &c.KeywordsFile},
	} {
		*field.target, err = tapHTTPTextSetting(field.leaf, field.flag, "").Resolve(v, flags)
		if err != nil {
			return c, err
		}
	}
	c.Content.CaptureBody = c.CaptureBody
	if err := c.Content.Validate(); err != nil {
		return c, err
	}
	if _, err := c.streamProcessorConfig(1); err != nil {
		return c, err
	}
	if _, err := c.analysisConfig(); err != nil {
		return c, err
	}
	return c, nil
}

func validTapHTTPStatus(text string) bool {
	code := func(s string) (int, bool) {
		if len(s) != 3 || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
			return 0, false
		}
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 100 && n <= 599
	}
	if _, ok := code(text); ok {
		return true
	}
	if len(text) == 3 && text[0] >= '1' && text[0] <= '5' && strings.EqualFold(text[1:], "xx") {
		return true
	}
	if len(text) == 7 && text[3] == '-' {
		a, okA := code(text[:3])
		b, okB := code(text[4:])
		return okA && okB && a <= b
	}
	return false
}

func (c tapHTTPConfig) loadSelectors() (tapHTTPConfig, error) {
	c.Ports = slices.Clone(c.Ports)
	c.Content.HostPatterns = slices.Clone(c.Content.HostPatterns)
	c.Content.URLPatterns = slices.Clone(c.Content.URLPatterns)
	c.Content.UserAgentPatterns = slices.Clone(c.Content.UserAgentPatterns)
	c.Content.ContentTypePatterns = slices.Clone(c.Content.ContentTypePatterns)
	c.Content.Methods = slices.Clone(c.Content.Methods)
	c.Content.StatusCodes = slices.Clone(c.Content.StatusCodes)
	c.Content.Keywords = slices.Clone(c.Content.Keywords)
	for _, file := range []struct {
		path, key string
		target    *[]string
	}{
		{c.HostsFile, "hosts_file", &c.Content.HostPatterns}, {c.PathsFile, "paths_file", &c.Content.URLPatterns}, {c.UserAgentsFile, "user_agents_file", &c.Content.UserAgentPatterns}, {c.ContentTypesFile, "content_types_file", &c.Content.ContentTypePatterns}, {c.KeywordsFile, "keywords_file", &c.Content.Keywords},
	} {
		if file.path == "" {
			continue
		}
		patterns, err := http.LoadPatternsFromFile(file.path)
		if err != nil {
			return c, fmt.Errorf("load tap.http.%s: %w", file.key, err)
		}
		if len(patterns) == 0 {
			return c, fmt.Errorf("tap.http.%s must contain at least one pattern", file.key)
		}
		for _, p := range patterns {
			if strings.ContainsFunc(p, unicode.IsControl) {
				return c, fmt.Errorf("tap.http.%s contains a control character", file.key)
			}
		}
		*file.target = append(*file.target, patterns...)
	}
	if err := c.Content.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

func (c tapHTTPConfig) streamProcessorConfig(packetLimit int) (http.HTTPHunterProcessorConfig, error) {
	stream := http.DefaultHTTPStreamFactoryConfig()
	stream.MaxGoroutines, stream.MaxHeaderBytes = c.MaxSessions, c.MaxHeaderBytes
	stream.CaptureBody, stream.MaxBodySize = c.CaptureBody, c.MaxBodySize
	stream.ServerPorts = make([]uint16, len(c.Ports))
	for i, p := range c.Ports {
		stream.ServerPorts[i] = uint16(p)
	}
	framing, err := http.HunterFramingReservation(stream)
	if err != nil {
		return http.HTTPHunterProcessorConfig{}, err
	}
	cfg := http.HTTPHunterProcessorConfig{Stream: stream, FramingBytes: framing, Reassembly: pipeline.DefaultReassemblyConfig(), Buffer: http.HunterBufferConfig{MaxBytes: uint64(c.BufferBytes), MaxPackets: packetLimit, MaxSessions: c.MaxSessions, MaxContentBytes: c.BufferBytes, MaxBodySize: c.MaxBodySize}}
	return cfg, cfg.Validate()
}

func (c tapHTTPConfig) analysisConfig() (*eventanalysis.HTTPConfig, error) {
	ports := make([]uint16, len(c.Ports))
	for i, p := range c.Ports {
		ports[i] = uint16(p)
	}
	filter := http.NewContentFilter(c.Content)
	cfg := &eventanalysis.HTTPConfig{Ports: ports, MaxHeaderBytes: c.MaxHeaderBytes, CaptureBody: c.CaptureBody, MaxBodySize: c.MaxBodySize, MaxRetainedBytes: uint64(c.BufferBytes), Selector: eventanalysis.HTTPMessageSelectorFunc(func(in eventanalysis.HTTPMessageSelectionInput) bool { return filter.Match(in.Metadata) })}
	return cfg, cfg.Validate()
}
