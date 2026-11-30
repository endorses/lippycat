package packetreceipt

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func ingressShapeMessage() *data.ReliablePacketMessage {
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", DestinationId: "central", AckScope: "central"}
	return &data.ReliablePacketMessage{ProtocolVersion: ProtocolVersion, Identity: id, Batch: &data.PacketBatch{HunterId: id.SourceId, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch, Sequence: 1}}
}

func TestValidateIngressShapeAcceptsExistingOperationsWithoutMutation(t *testing.T) {
	batch := ingressShapeMessage()
	batch.Batch.Sequence = math.MaxUint64
	batch.CurrentCapture = true
	loss := ingressShapeMessage()
	loss.Batch = nil
	loss.LossGeneration = 1
	// Pure validation has no configured range-count limit. Adjacent ordered
	// ranges and the uint64 boundary retain the store's existing semantics.
	loss.Losses = []*data.RawPacketLossRange{{First: 1, Last: 1}, {First: 2, Last: 2}, {First: 3, Last: 3}, {First: 4, Last: 4}, {First: 5, Last: math.MaxUint64}}
	retirement := ingressShapeMessage()
	retirement.Batch, retirement.RetireSession = nil, true
	for _, message := range []*data.ReliablePacketMessage{batch, loss, retirement} {
		before := proto.Clone(message)
		require.NoError(t, ValidateIngressShape(message))
		require.True(t, proto.Equal(before, message))
	}
}

func TestValidateIngressShapeRejectsMalformedOperationsWithoutMutation(t *testing.T) {
	require.Error(t, ValidateIngressShape(nil))
	for name, mutate := range map[string]func(*data.ReliablePacketMessage){
		"version":                  func(m *data.ReliablePacketMessage) { m.ProtocolVersion++ },
		"missing identity":         func(m *data.ReliablePacketMessage) { m.Identity = nil },
		"invalid identity":         func(m *data.ReliablePacketMessage) { m.Identity.SourceId = "" },
		"open-only version":        func(m *data.ReliablePacketMessage) { m.SessionRetirementVersion = 1 },
		"open-only file profile":   func(m *data.ReliablePacketMessage) { m.OfflineProvenanceVersion = 1 },
		"open-only fragments":      func(m *data.ReliablePacketMessage) { m.FragmentOriginalsVersion = 1 },
		"open-only fragment view":  func(m *data.ReliablePacketMessage) { m.FragmentViewRecipeVersion = 1 },
		"file profile wire shadow": func(m *data.ReliablePacketMessage) { m.ProtoReflect().SetUnknown([]byte{0x6a, 0x00}) },
		"unknown operation field":  func(m *data.ReliablePacketMessage) { m.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01}) },
		"source":                   func(m *data.ReliablePacketMessage) { m.Batch.HunterId = "other" },
		"session":                  func(m *data.ReliablePacketMessage) { m.Batch.ProducerSessionId = "other" },
		"capture":                  func(m *data.ReliablePacketMessage) { m.Batch.CaptureEpoch = "other" },
		"zero sequence":            func(m *data.ReliablePacketMessage) { m.Batch.Sequence = 0 },
		"batch and losses": func(m *data.ReliablePacketMessage) {
			m.Losses, m.LossGeneration = []*data.RawPacketLossRange{{First: 1, Last: 1}}, 1
		},
		"batch and generation": func(m *data.ReliablePacketMessage) { m.LossGeneration = 1 },
		"batch and retirement": func(m *data.ReliablePacketMessage) { m.RetireSession = true },
		"empty":                func(m *data.ReliablePacketMessage) { m.Batch = nil },
		"empty generation":     func(m *data.ReliablePacketMessage) { m.Batch, m.LossGeneration = nil, 1 },
		"loss without generation": func(m *data.ReliablePacketMessage) {
			m.Batch, m.Losses = nil, []*data.RawPacketLossRange{{First: 1, Last: 1}}
		},
		"nil loss": func(m *data.ReliablePacketMessage) {
			m.Batch, m.LossGeneration, m.Losses = nil, 1, []*data.RawPacketLossRange{nil}
		},
		"zero loss start": func(m *data.ReliablePacketMessage) {
			m.Batch, m.LossGeneration, m.Losses = nil, 1, []*data.RawPacketLossRange{{First: 0, Last: 1}}
		},
		"reversed loss": func(m *data.ReliablePacketMessage) {
			m.Batch, m.LossGeneration, m.Losses = nil, 1, []*data.RawPacketLossRange{{First: 2, Last: 1}}
		},
		"overlapping loss": func(m *data.ReliablePacketMessage) {
			m.Batch, m.LossGeneration, m.Losses = nil, 1, []*data.RawPacketLossRange{{First: 1, Last: 2}, {First: 2, Last: 3}}
		},
		"unordered loss": func(m *data.ReliablePacketMessage) {
			m.Batch, m.LossGeneration, m.Losses = nil, 1, []*data.RawPacketLossRange{{First: 4, Last: 5}, {First: 1, Last: 2}}
		},
		"retirement capture claim": func(m *data.ReliablePacketMessage) {
			m.Batch, m.RetireSession, m.CurrentCapture = nil, true, true
		},
		"retirement unknown field": func(m *data.ReliablePacketMessage) {
			m.Batch, m.RetireSession = nil, true
			m.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
		},
	} {
		t.Run(name, func(t *testing.T) {
			message := ingressShapeMessage()
			mutate(message)
			before := proto.Clone(message)
			require.Error(t, ValidateIngressShape(message))
			require.True(t, proto.Equal(before, message))
		})
	}
}
