package packetspool

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func provenanceSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	at := time.Unix(1<<40, 123)
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw) + 10, InterfaceIndex: 3}
	value := packetwire.OfflineProvenance{CaptureEpoch: "physical-file-epoch", ObservationTime: at, ObservationTimeKnown: true, Representation: packetwire.OfflineOriginal, Packet: offline.PacketProvenance{
		Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 3, LinkType: uint32(layers.LinkTypeRaw), Snaplen: 65535, TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -42}, SourcePath: "duplicate.pcapng.gz", SourceIndex: 4, PhysicalOrdinal: 17, LogicalSequence: 11, OriginalCapture: ci, EffectiveCapture: ci, OriginalLinkType: layers.LinkTypeRaw, EffectiveLinkType: layers.LinkTypeRaw}}
	sidecar, err := packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	return &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: raw, TimestampNs: packetwire.OfflineLegacyTimestamp(at), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceIndex: 3, LinkType: uint32(layers.LinkTypeRaw), OfflineProvenance: sidecar}}}
}

func TestPrepareOfflineProvenancePreservesCustodyAndStickyRotation(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			anchor, err := os.ReadFile(filepath.Join(cfg.Directory, identityName))
			require.NoError(t, err)
			first, err := s.Enqueue(packet("legacy pending"))
			require.NoError(t, err)
			before := cloneState(s.state)
			require.NoError(t, s.PrepareOfflineProvenance(1))
			require.Equal(t, uint32(1), s.OfflineProvenanceVersion())
			require.Equal(t, id, s.Identity())
			require.Equal(t, before.Records, s.state.Records)
			require.Equal(t, before.LastSequence, s.state.LastSequence)
			created := s.fs.create
			s.fs.create = func(name string, raw []byte) (securestore.Outcome, error) {
				encoded, err := s.read(stateName, maxManifest)
				require.NoError(t, err)
				var durable state
				require.NoError(t, json.Unmarshal(encoded, &durable))
				require.Equal(t, uint32(3), durable.Version, "fence must already be durable when record is created")
				require.Equal(t, uint32(1), durable.OfflineProvenanceVersion)
				return created(name, raw)
			}
			stored, err := s.Enqueue(provenanceSpoolBatch(t))
			require.NoError(t, err)
			require.True(t, stored.Stored)
			require.NotEqual(t, stored.Batch.CaptureEpoch, stored.Batch.Packets[0].OfflineProvenance.CaptureEpoch)
			s = reopenEpochSpool(t, cfg, s)
			batches, err := s.BatchesAfter(0, 10)
			require.NoError(t, err)
			require.Len(t, batches, 2)
			require.True(t, proto.Equal(stored.Batch, batches[1]))
			ack(t, s, first.Sequence)
			ack(t, s, stored.Sequence)
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "fresh-pass"))
			require.Equal(t, uint32(3), s.state.Version)
			require.Equal(t, uint32(1), s.OfflineProvenanceVersion())
			require.NotEqual(t, id.SessionID, s.Identity().SessionID)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, uint32(1), s.OfflineProvenanceVersion())
			after, err := os.ReadFile(filepath.Join(cfg.Directory, identityName))
			require.NoError(t, err)
			require.Equal(t, anchor, after)
		})
	}
}

func TestPrepareOfflineProvenancePublicationOutcomes(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, fault := range []string{"before", "uncertain-old", "uncertain-new", "committed-error"} {
			t.Run(fmt.Sprintf("encrypted=%t/%s", encrypted, fault), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				old := s.Identity()
				before := cloneState(s.state)
				replace := s.fs.replace
				injected := errors.New("preparation publication fault")
				s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
					require.Equal(t, stateName, name)
					switch fault {
					case "before":
						return securestore.NotCommitted, injected
					case "uncertain-old":
						return securestore.Uncertain, injected
					case "uncertain-new":
						out, err := replace(name, raw)
						require.Equal(t, securestore.Committed, out)
						require.NoError(t, err)
						return securestore.Uncertain, injected
					default:
						out, err := replace(name, raw)
						return out, errors.Join(err, injected)
					}
				}
				err := s.PrepareOfflineProvenance(1)
				require.ErrorIs(t, err, injected)
				expected := securestore.NotCommitted
				if fault == "committed-error" {
					expected = securestore.Committed
				} else if fault == "uncertain-old" || fault == "uncertain-new" {
					expected = securestore.Uncertain
				}
				require.Equal(t, expected, securestore.OutcomeOf(err))
				require.Equal(t, old, s.Identity())
				require.Equal(t, before.Records, s.state.Records)
				require.Equal(t, before.LastSequence, s.state.LastSequence)
				entries, err := filepath.Glob(filepath.Join(cfg.Directory, "*.packetbatch"))
				require.NoError(t, err)
				require.Empty(t, entries)
				if expected == securestore.Uncertain {
					_, err = s.Enqueue(provenanceSpoolBatch(t))
					require.ErrorIs(t, err, ErrUncertain)
				}
				if fault == "before" {
					_, err = s.Enqueue(provenanceSpoolBatch(t))
					require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
				}
				if fault == "committed-error" {
					require.NoError(t, s.PrepareOfflineProvenance(1), "idempotent retry must not publish again")
				}
				s = reopenEpochSpool(t, cfg, s)
				want := uint32(0)
				if fault == "uncertain-new" || fault == "committed-error" {
					want = 1
				}
				require.Equal(t, want, s.OfflineProvenanceVersion())
				require.NoError(t, s.PrepareOfflineProvenance(1))
				require.NoError(t, s.PrepareOfflineProvenance(1))
			})
		}
	}
}

func TestPreparedSpoolRecoversSidecarOrphanAfterUncertainAdmission(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			require.NoError(t, s.PrepareOfflineProvenance(1))
			s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
				return securestore.Uncertain, errors.New("crash before admission checkpoint")
			}
			_, err := s.Enqueue(provenanceSpoolBatch(t))
			require.ErrorIs(t, err, ErrUncertain)
			_, err = os.Stat(filepath.Join(cfg.Directory, recordName(1)))
			require.NoError(t, err)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, uint32(1), s.OfflineProvenanceVersion())
			require.Zero(t, s.Status().LastSequence)
			_, err = os.Stat(filepath.Join(cfg.Directory, recordName(1)))
			require.True(t, os.IsNotExist(err), "authenticated uncommitted orphan can be collected under durable profile")
			result, err := s.Enqueue(provenanceSpoolBatch(t))
			require.NoError(t, err)
			require.Equal(t, uint64(1), result.Sequence)
		})
	}
}

func TestPreparedSpoolRejectsMalformedBeforeMutationAndOlderReader(t *testing.T) {
	cfg := testConfig(t)
	s := createSpool(t, cfg)
	require.NoError(t, s.PrepareOfflineProvenance(0))
	require.Equal(t, uint32(1), s.state.Version)
	require.NoError(t, s.PrepareOfflineProvenance(1))
	require.ErrorIs(t, s.PrepareOfflineProvenance(0), packetwire.ErrOfflineProvenanceUnsupported)
	before := cloneState(s.state)
	s.orphans["must-not-collect"] = struct{}{}
	batch := provenanceSpoolBatch(t)
	batch.Packets[0].OfflineProvenance.Version = 2
	_, err := s.Enqueue(batch)
	require.Error(t, err)
	require.Equal(t, before, s.state)
	delete(s.orphans, "must-not-collect")
	raw, err := s.read(stateName, maxManifest)
	require.NoError(t, err)
	// This is the complete pre-profile checkpoint shape. Its strict decoder
	// refuses the upgraded checkpoint before any record or orphan processing.
	var old struct {
		Version                                  uint32
		Identity                                 Identity
		LastSequence, AckedSequence, LossVersion uint64
		Records                                  []record
		Losses                                   []LossRange
		OriginIdentity                           *Identity `json:",omitempty"`
		EpochGeneration                          uint64    `json:",omitempty"`
	}
	require.ErrorContains(t, decodeJSON(raw, &old), "unknown field")
	require.Equal(t, uint32(3), s.state.Version)
}

func TestPreparedSpoolPreservesMalformedSidecarRecovery(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprint(active), func(t *testing.T) {
			cfg := testConfig(t)
			s := createSpool(t, cfg)
			require.NoError(t, s.PrepareOfflineProvenance(1))
			batch := provenanceSpoolBatch(t)
			id := s.Identity()
			batch.HunterId, batch.ProducerSessionId, batch.CaptureEpoch, batch.Sequence = id.SourceID, id.SessionID, id.CaptureEpoch, 1
			batch.Packets[0].OfflineProvenance.Version = 2
			payload, err := proto.Marshal(batch)
			require.NoError(t, err)
			encoded, err := s.protect(recordName(1), payload, true)
			require.NoError(t, err)
			outcome, err := s.fs.create(recordName(1), encoded)
			require.NoError(t, err)
			require.Equal(t, securestore.Committed, outcome)
			if active {
				next := cloneState(s.state)
				next.LastSequence = 1
				digest := sha256.Sum256(encoded)
				next.Records = []record{{Sequence: 1, Created: cfg.Clock().UnixNano(), Size: uint64(len(encoded)), Digest: hex.EncodeToString(digest[:])}}
				committed, err := s.commit(next)
				require.NoError(t, err)
				require.True(t, committed)
			}
			checkpoint, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
			require.NoError(t, err)
			require.NoError(t, s.Close())
			rejected, err := Open(cfg)
			require.Error(t, err)
			require.Nil(t, rejected)
			after, err := os.ReadFile(filepath.Join(cfg.Directory, recordName(1)))
			require.NoError(t, err)
			require.Equal(t, encoded, after)
			after, err = os.ReadFile(filepath.Join(cfg.Directory, stateName))
			require.NoError(t, err)
			require.Equal(t, checkpoint, after)
		})
	}
}

func TestPrepareOfflineProvenanceFromRotatedLegacyCheckpoint(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.RotateCaptureEpoch(t.Context(), "legacy-second-pass"))
	require.Equal(t, uint32(2), s.state.Version)
	identity := s.Identity()
	result, err := s.Enqueue(packet("legacy pass pending"))
	require.NoError(t, err)
	require.NoError(t, s.PrepareOfflineProvenance(1))
	require.Equal(t, identity, s.Identity())
	require.Equal(t, uint64(1), s.state.EpochGeneration)
	require.NoError(t, s.validateState(s.state))
	require.ErrorIs(t, s.PrepareOfflineProvenance(2), packetwire.ErrOfflineProvenanceUnsupported)
	ack(t, s, result.Sequence)
	require.Equal(t, uint32(3), s.state.Version)
	for _, mutate := range []func(*state){
		func(next *state) { next.OfflineProvenanceVersion = 0 },
		func(next *state) { next.OfflineProvenanceVersion = 2 },
		func(next *state) { next.Version = 2 },
		func(next *state) { next.OriginIdentity = nil },
	} {
		next := cloneState(s.state)
		mutate(&next)
		require.Error(t, s.validateState(next))
	}
}
