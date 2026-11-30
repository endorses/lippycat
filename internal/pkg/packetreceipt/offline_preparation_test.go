package packetreceipt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func custodyOfflineMessage(t *testing.T, at time.Time) *data.ReliablePacketMessage {
	t.Helper()
	message := custodyTestMessage(1)
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	timestamp := &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}
	info := &data.OfflineCaptureInfo{Timestamp: timestamp, CaptureLength: 20, OriginalLength: 20, InterfaceIndex: 3}
	message.Batch.Packets[0] = &data.CapturedPacket{Data: raw, TimestampNs: packetwire.OfflineLegacyTimestamp(at), LinkType: 101, CaptureLength: 20, OriginalLength: 20, InterfaceIndex: 3, OfflineProvenance: &data.OfflinePacketProvenance{
		Version: 1, InputFile: "repeated-input.pcapng", ArgumentIndex: 2, PhysicalOrdinal: 7, LogicalSequence: 5, CaptureEpoch: "native-epoch", Representation: 1, OriginalLinkType: 101, EffectiveLinkType: 101,
		Context: &data.OfflineCaptureContext{Format: 2, ByteOrder: 1, SectionId: 4, InterfaceId: 3, LinkType: 101, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampOffset: -3}, OriginalCapture: info, EffectiveCapture: proto.Clone(info).(*data.OfflineCaptureInfo), ObservationTime: proto.Clone(timestamp).(*data.OfflineCaptureTime)}}
	_, err := packetwire.ValidateOfflinePacketProvenance(message.Batch.Packets[0])
	require.NoError(t, err)
	return message
}

func TestCustodyPrepareOfflineStickyAcrossProcessingRetirementAndRecovery(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "encrypted"}[encrypted], func(t *testing.T) {
			config := custodyTestConfig(t)
			if encrypted {
				config = encryptedCustodyConfig(t)
			}
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			identity, err := os.ReadFile(filepath.Join(config.Directory, identityName))
			require.NoError(t, err)
			legacy := custodyTestMessage(2)
			legacyReceipt, _, err := store.Accept(legacy)
			require.NoError(t, err)
			require.NoError(t, store.PrepareOfflineProvenance(0))
			require.Zero(t, store.OfflineProvenanceVersion())
			message := custodyOfflineMessage(t, time.Date(2500, 1, 2, 3, 4, 5, 987, time.UTC))
			_, _, err = store.Accept(message)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			require.NoError(t, store.PrepareOfflineProvenance(1))
			require.EqualValues(t, 1, store.OfflineProvenanceVersion())
			require.Equal(t, 2, store.state.Version)
			require.NoError(t, store.PrepareOfflineProvenance(1))
			require.Error(t, store.PrepareOfflineProvenance(0))
			require.Error(t, store.PrepareOfflineProvenance(2))
			receipt, duplicate, err := store.Accept(message)
			require.NoError(t, err)
			require.False(t, duplicate)
			digest, err := BatchDigest(message.Batch)
			require.NoError(t, err)
			require.Equal(t, digest, receipt.ContentSha256)
			signer, verifier := receiptAuthority(t, "offline-authority")
			require.NoError(t, signer.Sign(receipt))
			require.NoError(t, verifier.Verify(receipt, message.Identity, message.Batch))
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.EqualValues(t, 1, store.OfflineProvenanceVersion())
			pending, err := store.Pending(8)
			require.NoError(t, err)
			require.Len(t, pending, 2)
			var restored *data.PacketBatch
			for _, item := range pending {
				if item.Batch.Sequence == 1 {
					restored = item.Batch
				}
			}
			require.True(t, proto.Equal(message.Batch, restored))
			require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
			_, duplicate, err = store.Accept(message)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.NoError(t, store.Processed(message.Identity, 1, receipt.ContentSha256))
			require.NoError(t, store.Processed(legacy.Identity, 2, legacyReceipt.ContentSha256))
			retire := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: message.Identity, RetireSession: true}
			_, _, err = store.Accept(retire)
			require.ErrorIs(t, err, ErrRetirementPending)
			_, err = store.CompleteRetirement(retire.Identity)
			require.NoError(t, err)
			require.Equal(t, 3, store.state.Version)
			require.EqualValues(t, 1, store.OfflineProvenanceVersion())
			// An old strict checkpoint decoder cannot mistake the new format for v1,
			// including after sidecar payload retirement leaves only duplicate history.
			payload, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			var legacyState struct {
				Version     int             `json:"version"`
				StoreID     string          `json:"store_id"`
				Protection  string          `json:"protection"`
				Destination string          `json:"destination"`
				Sessions    json.RawMessage `json:"sessions"`
			}
			decoder := json.NewDecoder(bytes.NewReader(payload))
			decoder.DisallowUnknownFields()
			require.Error(t, decoder.Decode(&legacyState))
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, 3, store.state.Version)
			require.EqualValues(t, 1, store.OfflineProvenanceVersion())
			pending, err = store.Pending(8)
			require.NoError(t, err)
			require.Empty(t, pending)
			after, err := os.ReadFile(filepath.Join(config.Directory, identityName))
			require.NoError(t, err)
			require.Equal(t, identity, after)
			require.NoError(t, store.Close())
		})
	}
}

func TestCustodyOfflinePreparationPublicationOutcomes(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, outcome := range []securestore.Outcome{securestore.NotCommitted, securestore.Uncertain, securestore.Committed} {
			t.Run(map[bool]string{false: "private", true: "encrypted"}[encrypted]+"/"+map[securestore.Outcome]string{securestore.NotCommitted: "notcommitted", securestore.Uncertain: "uncertain", securestore.Committed: "committed"}[outcome], func(t *testing.T) {
				config := custodyTestConfig(t)
				if encrypted {
					config = encryptedCustodyConfig(t)
				}
				require.NoError(t, Initialize(config))
				store, err := Open(config)
				require.NoError(t, err)
				legacy := custodyTestMessage(2)
				_, _, err = store.Accept(legacy)
				require.NoError(t, err)
				injected := errors.New("injected preparation fault")
				replace := store.fs.replace
				calls := 0
				store.fs.replace = func(name string, payload []byte) (securestore.Outcome, error) {
					calls++
					if outcome != securestore.NotCommitted {
						actual, err := replace(name, payload)
						require.NoError(t, err)
						require.Equal(t, securestore.Committed, actual)
					}
					return outcome, injected
				}
				prepareErr := store.PrepareOfflineProvenance(1)
				require.ErrorIs(t, prepareErr, injected)
				var commitErr *securestore.CommitError
				require.ErrorAs(t, prepareErr, &commitErr)
				require.Equal(t, outcome, commitErr.Outcome)
				require.Equal(t, 1, calls)
				message := custodyOfflineMessage(t, time.Time{})
				switch outcome {
				case securestore.NotCommitted:
					require.Zero(t, store.OfflineProvenanceVersion())
					_, _, err = store.Accept(message)
					require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
					pending, err := store.Pending(8)
					require.NoError(t, err)
					require.Len(t, pending, 1)
				case securestore.Uncertain:
					require.Zero(t, store.OfflineProvenanceVersion())
					_, _, err = store.Accept(message)
					require.ErrorContains(t, err, "uncertain")
					require.ErrorContains(t, store.PrepareOfflineProvenance(1), "uncertain")
				case securestore.Committed:
					require.EqualValues(t, 1, store.OfflineProvenanceVersion())
					require.NoError(t, store.PrepareOfflineProvenance(1))
					require.Equal(t, 1, calls)
				}
				require.NoError(t, store.Close())
				store, err = Open(config)
				require.NoError(t, err)
				if outcome == securestore.NotCommitted {
					require.Zero(t, store.OfflineProvenanceVersion())
					require.NoError(t, store.PrepareOfflineProvenance(1))
				} else {
					require.EqualValues(t, 1, store.OfflineProvenanceVersion())
				}
				pending, err := store.Pending(8)
				require.NoError(t, err)
				require.Len(t, pending, 1, "preparation never admitted sidecar data")
				_, _, err = store.Accept(message)
				require.NoError(t, err)
				require.NoError(t, store.Close())
			})
		}
	}
}

func TestCustodyOfflineInvalidPreparationAndPayloadDoNotMutate(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	original, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	require.Error(t, store.PrepareOfflineProvenance(2))
	after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	require.Equal(t, original, after)
	require.NoError(t, store.PrepareOfflineProvenance(1))
	prepared, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	for name, mutate := range map[string]func(*data.CapturedPacket){"empty": func(p *data.CapturedPacket) { p.OfflineProvenance = &data.OfflinePacketProvenance{} }, "contradiction": func(p *data.CapturedPacket) { p.TimestampNs++ }, "nanos": func(p *data.CapturedPacket) { p.OfflineProvenance.OriginalCapture.Timestamp.Nanoseconds = 1e9 }, "unknown": func(p *data.CapturedPacket) { p.OfflineProvenance.ProtoReflect().SetUnknown([]byte{0x78, 0}) }, "shadow": func(p *data.CapturedPacket) {
		p.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), nil))
	}} {
		t.Run(name, func(t *testing.T) {
			message := custodyOfflineMessage(t, time.Unix(1, 2))
			mutate(message.Batch.Packets[0])
			receipt, duplicate, err := store.Accept(message)
			require.Error(t, err)
			require.Nil(t, receipt)
			require.False(t, duplicate)
			pending, err := store.Pending(1)
			require.NoError(t, err)
			require.Empty(t, pending)
			after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
			require.NoError(t, err)
			require.Equal(t, prepared, after)
		})
	}
	require.NoError(t, store.Close())
	require.ErrorIs(t, store.PrepareOfflineProvenance(1), os.ErrClosed)
}

func TestCustodyOfflineExactKnownAndMissingTimes(t *testing.T) {
	for name, at := range map[string]time.Time{"zero": {}, "epoch": time.Unix(0, 0), "year-zero": time.Date(0, 1, 1, 0, 0, 0, 3, time.UTC), "wide": time.Date(2500, 1, 1, 0, 0, 0, 4, time.UTC), "missing": {}} {
		t.Run(name, func(t *testing.T) {
			config := custodyTestConfig(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			require.NoError(t, store.PrepareOfflineProvenance(1))
			message := custodyOfflineMessage(t, at)
			if name == "missing" {
				p := message.Batch.Packets[0].OfflineProvenance
				p.Context.TimestampMissing = true
				p.OriginalCapture.Timestamp = nil
				p.EffectiveCapture.Timestamp = &data.OfflineCaptureTime{Seconds: 10}
				p.ObservationTime = &data.OfflineCaptureTime{Seconds: 20}
			}
			_, _, err = store.Accept(message)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			pending, err := store.Pending(1)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			require.True(t, proto.Equal(message.Batch, pending[0].Batch))
			_, known, err := packetwire.PacketOriginalTimestamp(pending[0].Batch.Packets[0])
			require.NoError(t, err)
			require.Equal(t, name != "missing", known)
			require.NoError(t, store.Close())
		})
	}
}

func TestCustodyOfflineRecoveryRejectsInvalidProfileAndPayloadWithoutRepair(t *testing.T) {
	for name, mutate := range map[string]func(*Store){
		"v1 profile1":    func(s *Store) { s.state.Version = 1 },
		"v2 profile0":    func(s *Store) { s.state.OfflineProvenanceVersion = 0 },
		"future version": func(s *Store) { s.state.OfflineProvenanceVersion = 2 },
		"semantic corruption": func(s *Store) {
			for _, session := range s.state.Sessions {
				for i := range session.Records {
					var batch data.PacketBatch
					require.NoError(t, proto.Unmarshal(session.Records[i].Payload, &batch))
					batch.Packets[0].OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1e9
					encoded, err := proto.Marshal(&batch)
					require.NoError(t, err)
					digest, err := BatchDigest(&batch)
					require.NoError(t, err)
					session.Records[i].Payload = encoded
					session.Records[i].Digest = hex.EncodeToString(digest)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := custodyTestConfig(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			require.NoError(t, store.PrepareOfflineProvenance(1))
			_, _, err = store.Accept(custodyOfflineMessage(t, time.Unix(1, 0)))
			require.NoError(t, err)
			mutate(store)
			encoded, err := store.encodeState(store.state)
			require.NoError(t, err)
			outcome, err := store.fs.replace(custodyName, encoded)
			require.NoError(t, err)
			require.Equal(t, securestore.Committed, outcome)
			require.NoError(t, store.Close())
			reopened, err := Open(config)
			require.Error(t, err)
			require.Nil(t, reopened)
			after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
			require.NoError(t, err)
			require.Equal(t, encoded, after)
		})
	}
}

func TestCustodyOfflineWireProfilePreservesPredecodeBounds(t *testing.T) {
	message := custodyOfflineMessage(t, time.Unix(1, 0))
	encoded, err := proto.Marshal(message.Batch)
	require.NoError(t, err)
	require.NoError(t, validateBatchWireProfile(encoded, len(encoded), 1, 0, 0))
	require.Error(t, validateBatchWireProfile(encoded, len(encoded)-1, 1, 0, 0))
	// Closed sidecar fields cannot be merged by protobuf decoding.
	sidecar := []byte{0x08, 1, 0x08, 1}
	packet := protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), sidecar)
	duplicate := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
	require.Error(t, validateBatchWireProfile(duplicate, len(duplicate), 1, 0, 0))
	many := bytes.Repeat([]byte{0x22, 0}, 65537)
	require.ErrorContains(t, validateBatchWireProfile(many, len(many), 1, 0, 0), "message limit")
	group := protowire.AppendTag(nil, 19, protowire.StartGroupType)
	raw := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), group)
	require.Error(t, validateBatchWireProfile(raw, len(raw), 1, 0, 0))
}

func TestCustodyOfflinePreparationByteBoundIsNotCommitted(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	original, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	store.config.MaxBytes = int64(len(original))
	err = store.PrepareOfflineProvenance(1)
	require.Error(t, err)
	require.Equal(t, securestore.NotCommitted, securestore.OutcomeOf(err))
	require.Zero(t, store.OfflineProvenanceVersion())
	require.Nil(t, store.fault)
	after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	require.Equal(t, original, after)
	require.NoError(t, store.Close())
}

func TestCustodyOfflinePreparationUncertainOldCheckpointRecovery(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "encrypted"}[encrypted], func(t *testing.T) {
			config := custodyTestConfig(t)
			if encrypted {
				config = encryptedCustodyConfig(t)
			}
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			legacy := custodyTestMessage(2)
			receipt, _, err := store.Accept(legacy)
			require.NoError(t, err)
			identity := store.identity
			original, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
			require.NoError(t, err)
			injected := errors.New("uncertain publication with old checkpoint surviving")
			store.fs.replace = func(string, []byte) (securestore.Outcome, error) { return securestore.Uncertain, injected }
			err = store.PrepareOfflineProvenance(1)
			require.ErrorIs(t, err, injected)
			require.Equal(t, securestore.Uncertain, securestore.OutcomeOf(err))
			require.Zero(t, store.OfflineProvenanceVersion())
			require.ErrorContains(t, store.PrepareOfflineProvenance(1), "uncertain")
			message := custodyOfflineMessage(t, time.Time{})
			_, _, err = store.Accept(message)
			require.ErrorContains(t, err, "uncertain")
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Zero(t, store.OfflineProvenanceVersion())
			require.Equal(t, 1, store.state.Version)
			require.Equal(t, identity, store.identity)
			pending, err := store.Pending(2)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			require.True(t, proto.Equal(legacy.Batch, pending[0].Batch))
			_, _, err = store.Accept(message)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
			require.NoError(t, err)
			require.Equal(t, original, after)
			require.NoError(t, store.Processed(legacy.Identity, 2, receipt.ContentSha256))
			require.Zero(t, store.OfflineProvenanceVersion())
			require.NoError(t, store.Close())
		})
	}
}
