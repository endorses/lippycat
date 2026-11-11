package voip

import (
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// policySIPInput gives legacy policy entry points the same precharged parse
// ownership as native retained parser callbacks. The temporary handle is borrowed
// by Analyze/Prepare and can be released once the policy call returns.
func policySIPInput(flow *sipflow.Orchestrator, payload []byte, event *sharedsip.Event, envelope *pipeline.PacketEnvelope, options sharedsip.ParseOptions, borrowed []*sipretention.Lease) (sipflow.Message, func(), error) {
	message := sipflow.Message{Payload: payload, Event: event, Envelope: envelope, ParseOptions: options}
	if len(borrowed) > 0 {
		message.Retention = borrowed[0]
	}
	if len(borrowed) > 1 {
		message.EnvelopeRetention = borrowed[1]
	}
	cleanup := func() {}
	if owner := flow.SIPRetentionOwner(); owner != nil && message.Retention == nil {
		bytes, metadata, err := sipretention.ParseWorkspaceCost(payload)
		if err != nil {
			return message, cleanup, err
		}
		bytes += uint64(len(payload))
		if message.EnvelopeRetention == nil && envelope != nil && len(envelope.Data) > len(payload) {
			bytes += uint64(len(envelope.Data) - len(payload))
		}
		lease, err := owner.TryReserve(bytes, metadata)
		if err != nil {
			return message, cleanup, err
		}
		cleanup = lease.Release
		message.Retention = lease
		// Reparse a legacy unowned Event under its new input/workspace claim.
		message.Event = nil
	}
	if message.Event == nil {
		parsed, err := sharedsip.Parse(payload, options)
		if err != nil {
			cleanup()
			return message, func() {}, err
		}
		message.Event = &parsed
	}
	return message, cleanup, nil
}
