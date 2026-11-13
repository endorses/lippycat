package packetreceipt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func retirementRequest(id *data.RawPacketIdentity) *data.ReliablePacketMessage {
	return &data.ReliablePacketMessage{ProtocolVersion: ProtocolVersion, Identity: proto.Clone(id).(*data.RawPacketIdentity), RetireSession: true}
}

func TestCustodyPendingRetirementSealsAppendPreservesRetriesAndRestarts(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "encrypted"}[encrypted], func(t *testing.T) {
			config := custodyTestConfig(t)
			if encrypted {
				config = encryptedCustodyConfig(t)
			}
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			message := custodyTestMessage(1)
			receipt, _, err := store.Accept(message)
			require.NoError(t, err)
			signer, verifier := receiptAuthority(t, "retirement-authority")
			require.NoError(t, signer.Sign(receipt))
			losses := retirementRequest(message.Identity)
			losses.RetireSession = false
			losses.LossGeneration = 1
			losses.Losses = []*data.RawPacketLossRange{{First: 2, Last: 3}}
			lossReceipt, _, err := store.Accept(losses)
			require.NoError(t, err)
			request := retirementRequest(message.Identity)
			retired, duplicate, err := store.Accept(request)
			require.ErrorIs(t, err, ErrRetirementPending)
			require.Nil(t, retired)
			require.False(t, duplicate)
			require.Equal(t, 3, store.state.Version)
			require.Zero(t, store.OfflineProvenanceVersion())
			ready, err := store.PendingRetirements(1)
			require.NoError(t, err)
			require.Empty(t, ready)
			retired, err = store.CompleteRetirement(message.Identity)
			require.ErrorIs(t, err, ErrRetirementPending)
			require.Nil(t, retired)
			duplicateReceipt, duplicate, err := store.Accept(message)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.Equal(t, receipt.ContentSha256, duplicateReceipt.ContentSha256)
			require.NoError(t, verifier.Verify(receipt, message.Identity, message.Batch))
			retriedLoss, duplicate, err := store.Accept(losses)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.True(t, proto.Equal(lossReceipt, retriedLoss))
			_, _, err = store.Accept(custodyTestMessage(4))
			require.ErrorIs(t, err, ErrSessionSealed)
			newerLoss := proto.Clone(losses).(*data.ReliablePacketMessage)
			newerLoss.LossGeneration = 2
			newerLoss.Losses = []*data.RawPacketLossRange{{First: 4, Last: 4}}
			_, _, err = store.Accept(newerLoss)
			require.ErrorIs(t, err, ErrSessionSealed)
			conflict := proto.Clone(message).(*data.ReliablePacketMessage)
			conflict.Batch.Packets[0].Data = []byte("different")
			_, _, err = store.Accept(conflict)
			require.ErrorContains(t, err, "conflicting")
			realReplace := store.fs.replace
			writes := 0
			store.fs.replace = func(name string, payload []byte) (securestore.Outcome, error) {
				writes++
				return realReplace(name, payload)
			}
			retired, duplicate, err = store.Accept(request)
			require.ErrorIs(t, err, ErrRetirementPending)
			require.True(t, duplicate)
			require.Nil(t, retired)
			require.Zero(t, writes)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			pending, err := store.Pending(1)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			require.True(t, proto.Equal(message.Batch, pending[0].Batch))
			require.NoError(t, verifier.Verify(receipt, message.Identity, pending[0].Batch))
			require.NoError(t, store.Processed(message.Identity, 1, receipt.ContentSha256))
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			ready, err = store.PendingRetirements(1)
			require.NoError(t, err)
			require.Len(t, ready, 1)
			require.True(t, proto.Equal(message.Identity, ready[0]))
			ready[0].SourceId = "caller mutation"
			ready, err = store.PendingRetirements(1)
			require.NoError(t, err)
			require.True(t, proto.Equal(message.Identity, ready[0]))
			retired, err = store.CompleteRetirement(message.Identity)
			require.NoError(t, err)
			require.True(t, retired.Retired)
			require.NoError(t, signer.Sign(retired))
			require.NoError(t, verifier.Verify(retired, message.Identity, nil))
			again, err := store.CompleteRetirement(message.Identity)
			require.NoError(t, err)
			require.True(t, again.Retired)
			ready, err = store.PendingRetirements(1)
			require.NoError(t, err)
			require.Empty(t, ready)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			again, duplicate, err = store.Accept(request)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.True(t, again.Retired)
			require.Equal(t, 3, store.state.Version)
			require.NoError(t, store.PrepareOfflineProvenance(1))
			require.Equal(t, 3, store.state.Version)
			require.NoError(t, store.Close())
		})
	}
}

func TestCustodyRetirementCanonicalEnvelopeBeforePendingAndRetiredRetry(t *testing.T) {
	mutations := map[string]func(*data.ReliablePacketMessage){
		"payload":         func(m *data.ReliablePacketMessage) { m.Batch = custodyTestMessage(1).Batch },
		"loss":            func(m *data.ReliablePacketMessage) { m.Losses = []*data.RawPacketLossRange{{First: 1, Last: 1}} },
		"loss generation": func(m *data.ReliablePacketMessage) { m.LossGeneration = 1 },
		"current":         func(m *data.ReliablePacketMessage) { m.CurrentCapture = true },
		"evidence offer":  func(m *data.ReliablePacketMessage) { m.LearnedEvidenceVersions = []uint32{1} },
		"link offer":      func(m *data.ReliablePacketMessage) { m.RawLinkTypeBits = 32 },
		"view offer":      func(m *data.ReliablePacketMessage) { m.PacketViewProfile = 1 },
		"unknown":         func(m *data.ReliablePacketMessage) { m.ProtoReflect().SetUnknown([]byte{0x78, 0}) },
	}
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	request := retirementRequest(custodyTestMessage(1).Identity)
	for _, phase := range []string{"open", "pending", "retired"} {
		t.Run(phase, func(t *testing.T) {
			before, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
			require.NoError(t, err)
			for name, mutate := range mutations {
				t.Run(name, func(t *testing.T) {
					m := proto.Clone(request).(*data.ReliablePacketMessage)
					mutate(m)
					receipt, _, err := store.Accept(m)
					require.Error(t, err)
					require.Nil(t, receipt)
				})
			}
			after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
			require.NoError(t, err)
			require.Equal(t, before, after)
			if phase == "open" {
				_, _, err = store.Accept(request)
				require.ErrorIs(t, err, ErrRetirementPending)
			} else if phase == "pending" {
				_, err = store.CompleteRetirement(request.Identity)
				require.NoError(t, err)
			}
		})
	}
}

func TestCustodyPendingRetirementUsesExistingBoundsAndLegacyHistory(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	message := custodyTestMessage(1)
	_, err = store.CompleteRetirement(message.Identity)
	require.Error(t, err)
	_, err = store.PendingRetirements(0)
	require.Error(t, err)
	original, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	store.config.MaxBytes = int64(len(original))
	_, _, err = store.Accept(retirementRequest(message.Identity))
	require.Error(t, err)
	require.Equal(t, securestore.NotCommitted, securestore.OutcomeOf(err))
	require.Equal(t, 1, store.state.Version)
	require.Empty(t, store.state.Sessions)
	store.config = config
	// Existing fully retired v1 tombstones remain accepted history after v3
	// upgrade of another session, without manufacturing a pending marker.
	key, err := sessionKey(message.Identity)
	require.NoError(t, err)
	next := store.clone()
	next.Sessions[key] = &custodySession{Identity: message.Identity, Retired: true}
	require.NoError(t, store.commit(next))
	_, _, err = store.Accept(retirementRequest(message.Identity))
	require.NoError(t, err)
	fresh := proto.Clone(message.Identity).(*data.RawPacketIdentity)
	fresh.ProducerSessionId = "fresh"
	_, _, err = store.Accept(retirementRequest(fresh))
	require.ErrorIs(t, err, ErrRetirementPending)
	require.NoError(t, store.validateState())
	require.Equal(t, 3, store.state.Version)
	_, err = store.CompleteRetirement(message.Identity)
	require.NoError(t, err)
	payload, err := store.read(custodyName, config.MaxBytes)
	require.NoError(t, err)
	type oldSession struct {
		Identity       *data.RawPacketIdentity    `json:"identity"`
		Records        []acceptedRecord           `json:"records"`
		Losses         []*data.RawPacketLossRange `json:"losses,omitempty"`
		LossGeneration uint64                     `json:"loss_generation"`
		LastLossDigest string                     `json:"last_loss_digest,omitempty"`
		Retired        bool                       `json:"retired"`
	}
	var oldState struct {
		Version                  int                    `json:"version"`
		OfflineProvenanceVersion uint32                 `json:"offline_provenance_version,omitempty"`
		StoreID                  string                 `json:"store_id"`
		Protection               string                 `json:"protection"`
		Destination              string                 `json:"destination"`
		Sessions                 map[string]*oldSession `json:"sessions"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	require.Error(t, decoder.Decode(&oldState))
	require.False(t, oldState.Version == 1 || oldState.Version == 2)
}

func TestCustodyRetirementCrashOutcomesPreserveUnambiguousRecovery(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, complete := range []bool{false, true} {
			for _, variant := range []string{"not committed", "uncertain old", "uncertain new", "committed error"} {
				name := map[bool]string{false: "private", true: "encrypted"}[encrypted] + "/" + map[bool]string{false: "request", true: "complete"}[complete] + "/" + variant
				t.Run(name, func(t *testing.T) {
					config := custodyTestConfig(t)
					if encrypted {
						config = encryptedCustodyConfig(t)
					}
					require.NoError(t, Initialize(config))
					store, err := Open(config)
					require.NoError(t, err)
					message := custodyTestMessage(1)
					receipt, _, err := store.Accept(message)
					require.NoError(t, err)
					require.NoError(t, store.Processed(message.Identity, 1, receipt.ContentSha256))
					request := retirementRequest(message.Identity)
					if complete {
						_, _, err = store.Accept(request)
						require.ErrorIs(t, err, ErrRetirementPending)
					}
					identity := store.identity
					realReplace := store.fs.replace
					injected := errors.New("injected retirement publication failure")
					outcome := securestore.NotCommitted
					if variant == "uncertain old" || variant == "uncertain new" {
						outcome = securestore.Uncertain
					}
					if variant == "committed error" {
						outcome = securestore.Committed
					}
					store.fs.replace = func(name string, payload []byte) (securestore.Outcome, error) {
						if variant == "uncertain new" || variant == "committed error" {
							actual, err := realReplace(name, payload)
							require.Equal(t, securestore.Committed, actual)
							require.NoError(t, err)
						}
						return outcome, injected
					}
					var retired *data.RawPacketReceipt
					if complete {
						retired, err = store.CompleteRetirement(message.Identity)
					} else {
						retired, _, err = store.Accept(request)
					}
					require.Nil(t, retired)
					require.ErrorIs(t, err, injected)
					require.Equal(t, outcome, securestore.OutcomeOf(err))
					if outcome == securestore.Uncertain {
						_, err = store.PendingRetirements(1)
						require.ErrorContains(t, err, "uncertain")
					}
					if outcome == securestore.Committed {
						if complete {
							retired, err = store.CompleteRetirement(message.Identity)
							require.NoError(t, err)
							require.True(t, retired.Retired)
						} else {
							_, duplicate, err := store.Accept(request)
							require.ErrorIs(t, err, ErrRetirementPending)
							require.True(t, duplicate)
						}
					}
					require.NoError(t, store.Close())
					store, err = Open(config)
					require.NoError(t, err)
					defer func() { require.NoError(t, store.Close()) }()
					require.Equal(t, identity, store.identity)
					key, err := sessionKey(message.Identity)
					require.NoError(t, err)
					published := variant == "uncertain new" || variant == "committed error"
					session := store.state.Sessions[key]
					require.Equal(t, complete || published, session.RetirementRequested)
					require.Equal(t, complete && published, session.Retired)
					require.Equal(t, receipt.ContentSha256, mustDecodeDigest(t, session.Records[0].Digest))
					if session.Retired {
						retry, _, err := store.Accept(request)
						require.NoError(t, err)
						require.True(t, retry.Retired)
					} else {
						_, _, err = store.Accept(request)
						require.ErrorIs(t, err, ErrRetirementPending)
						ready, err := store.PendingRetirements(1)
						require.NoError(t, err)
						require.Len(t, ready, 1)
					}
				})
			}
		}
	}
}

func mustDecodeDigest(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	require.NoError(t, err)
	return raw
}

func TestCustodyRetirementReceiptWaitsForCommittedCompletion(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	require.Equal(t, config.MaxSessions, store.SessionLimit())
	require.Zero(t, (*Store)(nil).SessionLimit())
	request := retirementRequest(custodyTestMessage(1).Identity)
	_, _, err = store.Accept(request)
	require.ErrorIs(t, err, ErrRetirementPending)
	entered, release := make(chan struct{}), make(chan struct{})
	realReplace := store.fs.replace
	store.fs.replace = func(name string, payload []byte) (securestore.Outcome, error) {
		close(entered)
		<-release
		return realReplace(name, payload)
	}
	type result struct {
		receipt *data.RawPacketReceipt
		err     error
	}
	completed, retried := make(chan result, 1), make(chan result, 1)
	go func() { r, err := store.CompleteRetirement(request.Identity); completed <- result{r, err} }()
	<-entered
	started := make(chan struct{})
	go func() { close(started); r, _, err := store.Accept(request); retried <- result{r, err} }()
	<-started
	defer func() {
		close(release)
		for _, results := range []chan result{completed, retried} {
			result := <-results
			require.NoError(t, result.err)
			require.NotNil(t, result.receipt)
			require.True(t, result.receipt.Retired)
		}
	}()
	select {
	case result := <-retried:
		// Restore the buffered result so cleanup still joins both producers.
		retried <- result
		t.Fatalf("receipt escaped uncommitted retirement: %+v", result)
	default:
	}
}
