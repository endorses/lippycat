package types

import (
	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

// ProtocolDiagnostics contains independent receiver-owned snapshots. Neither
// population contributes to source packet counts, loss rates, or health.
type ProtocolDiagnostics struct {
	SIPRetry   *management.SIPRetryTelemetry
	PCAPWriter *management.PcapWriterTelemetry
}

// Clone preserves unavailable and future metadata while detaching all referents.
func (d ProtocolDiagnostics) Clone() ProtocolDiagnostics {
	return ProtocolDiagnostics{SIPRetry: CloneSIPRetryTelemetry(d.SIPRetry), PCAPWriter: ClonePCAPWriterTelemetry(d.PCAPWriter)}
}

func CloneSIPRetryTelemetry(value *management.SIPRetryTelemetry) *management.SIPRetryTelemetry {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.SIPRetryTelemetry)
}

func ClonePCAPWriterTelemetry(value *management.PcapWriterTelemetry) *management.PcapWriterTelemetry {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*management.PcapWriterTelemetry)
}

// ProtocolDiagnosticsHandler optionally receives a replacement status snapshot.
// Nil members clear previous availability; no snapshot is accumulated here.
type ProtocolDiagnosticsHandler interface {
	OnProtocolDiagnostics(value ProtocolDiagnostics, processorAddr string)
}
