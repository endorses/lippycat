package voip

import (
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
)

// reserveSIPMetadata covers output-specific SMS cloning and port parsing before
// constructing transport metadata. Existing result scalar strings stay shared.
func reserveSIPMetadata(owner *sipretention.Owner, result pipeline.SIPResult) (*sipretention.Lease, error) {
	if owner == nil {
		return nil, nil
	}
	metadata := uint64(unsafe.Sizeof(data.PacketMetadata{})) + uint64(unsafe.Sizeof(data.SIPMetadata{})) + 128 + uint64(len(result.SDP))*4*uint64(unsafe.Sizeof(""))
	var payload uint64
	if m := result.SMS; m != nil {
		payload = uint64(64 + 2*len(m.Header) + 5*len(m.Assembly.Received) + 5*len(m.Assembly.Missing))
		metadata += uint64(unsafe.Sizeof(sms.Message{})) + uint64(unsafe.Sizeof(data.SMSMetadata{})) + uint64(unsafe.Sizeof(data.SMSMetadata_Assembly{})) + uint64(unsafe.Sizeof(data.SMSMetadata_Concatenation{})) + 64 + 3*uint64(len(m.From)+len(m.To))
	}
	return owner.TryReserve(payload, metadata)
}
