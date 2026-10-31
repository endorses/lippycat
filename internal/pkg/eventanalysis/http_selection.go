package eventanalysis

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// HTTPMessageSelectionInput contains borrowed completed-framer facts. The
// selector must neither mutate nor retain them. Addresses describe the captured
// transport direction; they are not derived from application authority text.
type HTTPMessageSelectionInput struct {
	Metadata            *types.HTTPMetadata
	Source, Destination netip.Addr
}

// HTTPMessageSelector selects completed HTTP output, including its file
// observations. It does not select connection/inventory observations. Calls run
// under the runtime mutex; implementations must not reenter this runtime.
// Capture authority and policy-generation fencing remain the caller's job.
type HTTPMessageSelector interface {
	MatchHTTPMessage(HTTPMessageSelectionInput) bool
}
type HTTPMessageSelectorFunc func(HTTPMessageSelectionInput) bool

func (f HTTPMessageSelectorFunc) MatchHTTPMessage(input HTTPMessageSelectionInput) bool {
	return f != nil && f(input)
}

// HTTPConfig supplies an explicit completed-message selection profile. The
// existing combined bidirectional application/control framing envelope still
// applies. A positive MaxRetainedBytes also accounts shared active HTTP framing
// ownership across connections and sources; zero preserves legacy internal
// per-connection accounting. Independent trackers, output queues and empty
// native cache capacity are outside this logical framing budget.
// Body limits bound the selector's preview, not accepted file analysis content.
type HTTPConfig struct {
	MaxRetainedBytes uint64
	Ports            []uint16
	MaxHeaderBytes   int
	CaptureBody      bool
	MaxBodySize      int
	Selector         HTTPMessageSelector
}

// Validate checks explicit bounds without constructing a runtime or dispatcher.
func (c *HTTPConfig) Validate() error {
	if c == nil {
		return nil
	}
	if len(c.Ports) == 0 || c.MaxHeaderBytes <= 0 || c.MaxHeaderBytes > maxReassembledApplicationBytes || c.MaxBodySize < 0 || c.MaxBodySize > maxReassembledApplicationBytes || c.CaptureBody && c.MaxBodySize == 0 {
		return fmt.Errorf("invalid HTTP event framing/preview configuration")
	}
	for _, port := range c.Ports {
		if port == 0 {
			return fmt.Errorf("HTTP event ports must be nonzero")
		}
	}
	if c.MaxRetainedBytes > 0 {
		workspace, err := HTTPFramingReservation(*c)
		if err != nil {
			return err
		}
		minimum := uint64(workspace) + httpFixedConnectionBytes()
		if c.MaxRetainedBytes < minimum {
			return fmt.Errorf("HTTP retained byte limit %d is below minimum connection reservation %d", c.MaxRetainedBytes, minimum)
		}
	}
	return nil
}
func normalizeHTTPConfig(input *HTTPConfig) (*HTTPConfig, error) {
	if err := input.Validate(); err != nil {
		return nil, err
	}
	if input == nil {
		return nil, nil
	}
	result := *input
	result.Ports = slices.Clone(input.Ports)
	slices.Sort(result.Ports)
	result.Ports = slices.Compact(result.Ports)
	return &result, nil
}

func (r *Runtime) configuredHTTPPort(port uint16) bool {
	return r.cfg.HTTP != nil && slices.Contains(r.cfg.HTTP.Ports, port)
}
func (r *Runtime) configuredHTTPFlow(flow gopacket.Flow) bool {
	return r.configuredHTTPPort(flowPort(flow.Src())) || r.configuredHTTPPort(flowPort(flow.Dst()))
}
func (r *Runtime) httpHeaderLimit() int {
	if r.cfg.HTTP != nil {
		return r.cfg.HTTP.MaxHeaderBytes
	}
	return maxReassembledApplicationBytes
}
func (r *Runtime) selectCompletedHTTP(env events.Envelope, completed *types.HTTPMetadata) bool {
	cfg := r.cfg.HTTP
	if cfg == nil {
		return true
	}
	if !r.configuredHTTPPort(env.Flow.SourcePort) && !r.configuredHTTPPort(env.Flow.DestinationPort) {
		return false
	}
	if cfg.Selector == nil {
		return true
	}
	if completed == nil {
		return false
	}
	preview := *completed
	if !cfg.CaptureBody {
		preview.BodyPreview = ""
	} else if len(preview.BodyPreview) > cfg.MaxBodySize {
		preview.BodyPreview = preview.BodyPreview[:cfg.MaxBodySize]
	}
	preview.BodyTruncated = preview.BodyTruncated || preview.BodySize > len(preview.BodyPreview)
	return cfg.Selector.MatchHTTPMessage(HTTPMessageSelectionInput{Metadata: &preview, Source: env.Flow.SourceAddress, Destination: env.Flow.DestinationAddress})
}

// emitHTTP is the only path that supplies trusted completed-framer metadata.
// Plain transported metadata cannot assert this provenance to a configured gate.
func (s *applicationStream) emitHTTP(mark reassemblyMark, metadata *types.HTTPMetadata) {
	s.emitApplication(mark.ctx, mark.ci, &data.PacketMetadata{Http: protocolmeta.HTTPToProto(metadata, s.runtime.cfg.IncludeHTTPHeaders)}, metadata)
}
