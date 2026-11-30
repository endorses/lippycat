//go:build hunter || all

package hunt

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterHTTPKeylogSettings = []cmdutil.StringSetting{
	{Key: "hunter.http.tls_keylog", Flag: "tls-keylog", Environment: "LIPPYCAT_HUNTER_HTTP_TLS_KEYLOG"},
	{Key: "hunter.http.tls_keylog_pipe", Flag: "tls-keylog-pipe", Environment: "LIPPYCAT_HUNTER_HTTP_TLS_KEYLOG_PIPE"},
}

// validateHunterHTTPMode resolves explicit flags, documented environment and
// native configuration before any file, capture or runtime resource is opened.
// Empty is a clearing value; rejected paths never reach keylog file validation.
func validateHunterHTTPKeylogMode(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, setting := range hunterHTTPKeylogSettings {
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return err
		}
		if value != "" {
			return fmt.Errorf("%s: HTTPS content mode is unsupported by the HTTP hunter; local matched-session decryption and authorized key delivery are not implemented", setting.Key)
		}
	}
	return nil
}

var hunterHTTPPortsSetting = cmdutil.StringSetting{Key: "hunter.http.ports", Flag: "http-port", Environment: "LIPPYCAT_HUNTER_HTTP_PORTS", Default: "80,8080,8000,3000,8888"}
var hunterHTTPCaptureBodySetting = cmdutil.BoolSetting{Key: "hunter.http.capture_body", Flag: "capture-body", Environment: "LIPPYCAT_HUNTER_HTTP_CAPTURE_BODY"}
var hunterHTTPBodySizeSetting = cmdutil.CountSetting{Key: "hunter.http.max_body_size", Flag: "max-body-size", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_BODY_SIZE", Default: 65536}

// Retention follows the existing bounded protocol-buffer convention. Operators
// may lower or raise the logical envelope; these values are not performance gates.
var hunterHTTPBufferBytesSetting = cmdutil.CountSetting{Key: "hunter.http.buffer_bytes", Flag: "http-buffer-bytes", Environment: "LIPPYCAT_HUNTER_HTTP_BUFFER_BYTES", Default: 64 << 20}
var hunterHTTPMaxSessionsSetting = cmdutil.CountSetting{Key: "hunter.http.max_sessions", Flag: "http-max-sessions", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_SESSIONS", Default: 1000}
var hunterHTTPHeaderBytesSetting = cmdutil.CountSetting{Key: "hunter.http.max_header_bytes", Flag: "http-max-header-bytes", Environment: "LIPPYCAT_HUNTER_HTTP_MAX_HEADER_BYTES", Default: http.DefaultMaxHTTPHeaderBytes}

func hunterHTTPTextSetting(leaf, flag string) cmdutil.StringSetting {
	return cmdutil.StringSetting{Key: "hunter.http." + leaf, Flag: flag, Environment: "LIPPYCAT_HUNTER_HTTP_" + strings.ToUpper(leaf)}
}

type hunterHTTPConfig struct {
	Ports                                    []int
	CaptureBody                              bool
	MaxBodySize                              int
	BufferBytes, MaxSessions, MaxHeaderBytes int
	Content                                  http.ContentFilterConfig
}

func validateHunterHTTPMode(v *viper.Viper, flags *pflag.FlagSet) error {
	effective, err := resolveHunterHTTPConfig(v, flags)
	if err != nil {
		return err
	}
	mode, err := hunterForwardModeSetting.Resolve(v, flags)
	if err != nil {
		return err
	}
	if strings.EqualFold(mode, "events") {
		fallback, err := eventFallbackSetting.Resolve(v, flags)
		if err != nil {
			return err
		}
		if fallback {
			return fmt.Errorf("HTTP event selection does not support packet fallback")
		}
		_, err = effective.eventProcessorConfig()
		return err
	}
	// Validate the framing/retention relationship before pre-run debug setup.
	// Common capture validation supplies the actual positive packet count later.
	_, err = effective.streamProcessorConfig(1)
	return err
}

func resolveHunterHTTPConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterHTTPConfig, error) {
	var result hunterHTTPConfig
	if err := validateHunterHTTPKeylogMode(v, flags); err != nil {
		return result, err
	}
	text, err := hunterHTTPPortsSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	result.Ports, err = parseHunterHTTPPorts(text)
	if err != nil {
		return result, err
	}
	result.CaptureBody, err = hunterHTTPCaptureBodySetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	result.MaxBodySize, err = hunterHTTPBodySizeSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	if result.MaxBodySize <= 0 {
		return result, fmt.Errorf("%s must be positive", hunterHTTPBodySizeSetting.Key)
	}
	for _, item := range []struct {
		setting cmdutil.CountSetting
		target  *int
	}{
		{hunterHTTPBufferBytesSetting, &result.BufferBytes}, {hunterHTTPMaxSessionsSetting, &result.MaxSessions}, {hunterHTTPHeaderBytesSetting, &result.MaxHeaderBytes},
	} {
		value, err := item.setting.Resolve(v, flags)
		if err != nil {
			return result, err
		}
		if value <= 0 {
			return result, fmt.Errorf("%s must be positive", item.setting.Key)
		}
		*item.target = value
	}
	for _, field := range []struct {
		leaf, flag string
		target     *[]string
	}{
		{"host", "host", &result.Content.HostPatterns},
		{"path", "path", &result.Content.URLPatterns},
		{"method", "method", &result.Content.Methods},
		{"status", "status", &result.Content.StatusCodes},
		{"keywords", "keywords", &result.Content.Keywords},
	} {
		setting := hunterHTTPTextSetting(field.leaf, field.flag)
		value, err := setting.Resolve(v, flags)
		if err != nil {
			return result, err
		}
		if value == "" {
			continue
		}
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" || !utf8.ValidString(part) || strings.ContainsFunc(part, unicode.IsControl) {
				return result, fmt.Errorf("%s must contain nonempty comma-separated text without control characters", setting.Key)
			}
			if field.leaf == "host" {
				if _, ok := http.CanonicalSelectionHost(part, true); !ok {
					return result, fmt.Errorf("%s must contain valid host patterns", setting.Key)
				}
			}
			if field.leaf == "path" && !http.ValidSelectionURLPattern(part) {
				return result, fmt.Errorf("%s must contain escaped origin path patterns", setting.Key)
			}
			if field.leaf == "method" {
				if strings.ContainsFunc(part, func(r rune) bool {
					return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r))
				}) {
					return result, fmt.Errorf("%s must contain HTTP method tokens", setting.Key)
				}
				part = strings.ToUpper(part)
			}
			if field.leaf == "status" && !validHunterHTTPStatus(part) {
				return result, fmt.Errorf("%s must contain status codes from 100 through 599, class patterns such as 4xx, or ordered ranges", setting.Key)
			}
			*field.target = append(*field.target, strings.Clone(part))
		}
	}
	result.Content.CaptureBody = result.CaptureBody
	if err := result.Content.Validate(); err != nil {
		return result, err
	}
	return result, nil
}

func parseHunterHTTPPorts(text string) ([]int, error) {
	invalid := func() ([]int, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", hunterHTTPPortsSetting.Key)
	}
	parts := strings.Split(text, ",")
	if len(parts) > 65535 {
		return invalid()
	}
	result := make([]int, 0, len(parts))
	seen := make(map[int]bool, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 || seen[int(port)] {
			return invalid()
		}
		result = append(result, int(port))
		seen[int(port)] = true
	}
	return result, nil
}

func validHunterHTTPStatus(text string) bool {
	code := func(value string) (int, bool) {
		if len(value) != 3 || strings.ContainsFunc(value, func(r rune) bool { return r < '0' || r > '9' }) {
			return 0, false
		}
		n, err := strconv.Atoi(value)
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

func (c hunterHTTPConfig) processorConfig() http.ProcessorConfig {
	return http.ProcessorConfig{Ports: c.Ports, CaptureBody: c.CaptureBody, MaxBodySize: c.MaxBodySize,
		HostPatterns: c.Content.HostPatterns, PathPatterns: c.Content.URLPatterns, Methods: c.Content.Methods,
		ContentFilter: http.NewContentFilter(c.Content)}
}

func (c hunterHTTPConfig) streamProcessorConfig(packetLimit int) (http.HTTPHunterProcessorConfig, error) {
	stream := http.DefaultHTTPStreamFactoryConfig()
	stream.MaxGoroutines, stream.MaxHeaderBytes = c.MaxSessions, c.MaxHeaderBytes
	stream.CaptureBody, stream.MaxBodySize = c.CaptureBody, c.MaxBodySize
	stream.ServerPorts = make([]uint16, len(c.Ports))
	for i, port := range c.Ports {
		stream.ServerPorts[i] = uint16(port)
	}
	framing, err := http.HunterFramingReservation(stream)
	if err != nil {
		return http.HTTPHunterProcessorConfig{}, err
	}
	if packetLimit <= 0 {
		return http.HTTPHunterProcessorConfig{}, fmt.Errorf("hunter.buffer_size must be positive for HTTP retention")
	}
	if framing >= c.BufferBytes {
		return http.HTTPHunterProcessorConfig{}, fmt.Errorf("hunter.http.buffer_bytes must exceed the configured HTTP framing reservation (%d bytes)", framing)
	}
	result := http.HTTPHunterProcessorConfig{Stream: stream, FramingBytes: framing, Reassembly: pipeline.DefaultReassemblyConfig(), Buffer: http.HunterBufferConfig{MaxBytes: uint64(c.BufferBytes), MaxPackets: packetLimit, MaxSessions: c.MaxSessions, MaxContentBytes: c.BufferBytes, MaxBodySize: c.MaxBodySize}}
	if err := result.Validate(); err != nil {
		return http.HTTPHunterProcessorConfig{}, fmt.Errorf("hunter HTTP retention: %w", err)
	}
	return result, nil
}

// eventProcessorConfig maps the same resolved settings into the completed event
// path. Its aggregate ledger and existing per-connection envelope are additional
// framing constraints, validated before the runtime allocates capture resources.
func (c hunterHTTPConfig) eventProcessorConfig() (*hunter.HTTPEventConfig, error) {
	if c.BufferBytes <= 0 {
		return nil, fmt.Errorf("hunter.http.buffer_bytes must be positive")
	}
	ports := make([]uint16, len(c.Ports))
	for i, port := range c.Ports {
		ports[i] = uint16(port)
	}
	result := &hunter.HTTPEventConfig{Ports: ports, MaxHeaderBytes: c.MaxHeaderBytes, MaxBodySize: c.MaxBodySize, MaxSessions: c.MaxSessions, MaxRetainedBytes: uint64(c.BufferBytes), Content: c.Content}
	if err := result.Validate(); err != nil {
		return nil, err
	}
	return result, nil
}

func (c hunterHTTPConfig) applyForwardingConfig(config *hunter.Config) error {
	if config.ForwardMode == "events" {
		if config.EventFallbackToPackets {
			return fmt.Errorf("HTTP event selection does not support packet fallback")
		}
		event, err := c.eventProcessorConfig()
		if err != nil {
			return err
		}
		config.HTTPEvents = event
		config.HTTPPacketProcessorFactory = nil
		return nil
	}
	processor, err := c.streamProcessorConfig(config.BufferSize)
	if err != nil {
		return err
	}
	config.HTTPEvents = nil
	config.HTTPPacketProcessorFactory = func(ctx context.Context, h *hunter.Hunter) (*http.HTTPPacketProcessor, error) {
		pass := processor
		if clock := h.CaptureProtocolClock(); clock != nil && !clock.Replay() {
			pass.Reassembly.Clock = pipeline.WithObservationNow(pass.Reassembly.Clock, clock.Now)
		}
		return http.NewHTTPPacketProcessor(ctx, h, http.NewContentFilter(c.Content), pass)
	}
	return nil
}
