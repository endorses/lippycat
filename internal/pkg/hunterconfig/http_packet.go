//go:build cli || hunter || tap || all

package hunterconfig

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// PacketStreamConfig resolves the native HTTP stream configuration and checks
// its framing reservation before the runtime or diagnostics consume it.
func (r HTTPResources) PacketStreamConfig(packetLimit int) (http.HTTPStreamFactoryConfig, int, error) {
	stream := http.DefaultHTTPStreamFactoryConfig()
	stream.MaxGoroutines, stream.MaxHeaderBytes = r.MaxSessions, r.MaxHeaderBytes
	stream.CaptureBody, stream.MaxBodySize = r.CaptureBody, r.MaxBodySize
	stream.ServerPorts = make([]uint16, len(r.Ports))
	for i, port := range r.Ports {
		stream.ServerPorts[i] = uint16(port)
	}
	framing, err := http.HunterFramingReservation(stream)
	if err != nil {
		return http.HTTPStreamFactoryConfig{}, 0, err
	}
	if packetLimit <= 0 {
		return http.HTTPStreamFactoryConfig{}, 0, fmt.Errorf("hunter.buffer_size must be positive for HTTP retention")
	}
	if framing >= r.BufferBytes {
		return http.HTTPStreamFactoryConfig{}, 0, fmt.Errorf("hunter.http.buffer_bytes must exceed the configured HTTP framing reservation (%d bytes)", framing)
	}
	return stream, framing, nil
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
	} else if _, _, err := resources.PacketStreamConfig(r.BufferSize); err != nil {
		return Resources{}, err
	}
	r.http = &resources
	for key, source := range resources.Sources {
		r.sources[key] = source
	}
	return r, nil
}
