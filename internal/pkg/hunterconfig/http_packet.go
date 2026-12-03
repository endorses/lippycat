//go:build cli || hunter || tap || all

package hunterconfig

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// PacketProcessorConfig checks the framing, workspace and retention limits
// used by the native packet processor before capture or inspection.
func (r HTTPResources) PacketProcessorConfig(packetLimit int) (http.HTTPHunterProcessorConfig, error) {
	stream := http.DefaultHTTPStreamFactoryConfig()
	stream.MaxGoroutines, stream.MaxHeaderBytes = r.MaxSessions, r.MaxHeaderBytes
	stream.CaptureBody, stream.MaxBodySize = r.CaptureBody, r.MaxBodySize
	stream.ServerPorts = make([]uint16, len(r.Ports))
	for i, port := range r.Ports {
		stream.ServerPorts[i] = uint16(port)
	}
	framing, err := http.HunterFramingReservation(stream)
	if err != nil {
		return http.HTTPHunterProcessorConfig{}, err
	}
	if packetLimit <= 0 {
		return http.HTTPHunterProcessorConfig{}, fmt.Errorf("hunter.buffer_size must be positive for HTTP retention")
	}
	if framing >= r.BufferBytes {
		return http.HTTPHunterProcessorConfig{}, fmt.Errorf("hunter.http.buffer_bytes must exceed the configured HTTP framing reservation (%d bytes)", framing)
	}
	cfg := http.HTTPHunterProcessorConfig{
		Stream: stream, FramingBytes: framing, Reassembly: pipeline.DefaultReassemblyConfig(),
		Buffer: http.HunterBufferConfig{
			MaxBytes: uint64(r.BufferBytes), MaxPackets: packetLimit, MaxSessions: r.MaxSessions,
			MaxContentBytes: r.BufferBytes, MaxBodySize: r.MaxBodySize,
		},
	}
	if err := cfg.Validate(); err != nil {
		return http.HTTPHunterProcessorConfig{}, fmt.Errorf("hunter HTTP retention: %w", err)
	}
	return cfg, nil
}

// ResolveHTTP adds the dedicated HTTP port, framing, and retention settings.
func ResolveHTTP(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	resources, err := ResolveHTTPResources(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if r.forwardMode.effective == "events" {
		ports := make([]uint16, len(resources.Ports))
		for i, port := range resources.Ports {
			ports[i] = uint16(port)
		}
		parser := eventanalysis.HTTPConfig{
			Ports: ports, MaxHeaderBytes: resources.MaxHeaderBytes, CaptureBody: resources.CaptureBody,
			MaxBodySize: resources.MaxBodySize, MaxRetainedBytes: uint64(resources.BufferBytes),
		}
		if err := parser.Validate(); err != nil {
			return Resources{}, err
		}
	} else if _, err := resources.PacketProcessorConfig(r.BufferSize); err != nil {
		return Resources{}, err
	}
	r.http = &resources
	for key, source := range resources.Sources {
		r.sources[key] = source
	}
	return r, nil
}
