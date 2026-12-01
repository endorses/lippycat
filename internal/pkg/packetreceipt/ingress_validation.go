package packetreceipt

import (
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
)

func hasOpenOnlyNegotiation(message *data.ReliablePacketMessage) bool {
	return message.SessionRetirementVersion != 0 || message.OfflineProvenanceVersion != 0 ||
		message.FragmentOriginalsVersion != 0 || message.FragmentViewRecipeVersion != 0 || message.LiveFragmentOriginalsVersion != 0 ||
		message.OfflineTcpOriginalsVersion != 0 || message.LiveTcpOriginalsVersion != 0
}

// ValidateIngressShape checks an established-stream operation without accepting
// custody. It mirrors Store.Accept's identity and operation-shape rules, but
// does not inspect storage limits, history, authorization or destination state.
// Transport negotiation and packet decoding remain the ingress owner's checks.
func ValidateIngressShape(message *data.ReliablePacketMessage) error {
	if message == nil || len(message.ProtoReflect().GetUnknown()) != 0 || message.ProtocolVersion != ProtocolVersion || ValidIdentity(message.Identity) != nil {
		return errors.New("invalid raw custody identity")
	}
	if hasOpenOnlyNegotiation(message) {
		return errors.New("raw session negotiation is open-only")
	}
	if message.RetireSession && !canonicalRetirement(message) {
		return errors.New("invalid raw retirement envelope")
	}
	if message.Batch != nil {
		if len(message.Losses) > 0 || message.LossGeneration != 0 || message.RetireSession || !batchMatches(message.Identity, message.Batch) {
			return errors.New("raw payload and identity contract mismatch")
		}
		return nil
	}
	if len(message.Losses) > 0 {
		if message.LossGeneration == 0 || message.RetireSession {
			return errors.New("invalid raw loss coverage")
		}
		return validLosses(message.Losses)
	}
	if message.RetireSession {
		return nil
	}
	return errors.New("empty raw acceptance request")
}
