package eventspool

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func appendDestinationMetadataField(t *testing.T, payload []byte, name string, value any) []byte {
	t.Helper()
	encodedName, err := json.Marshal(name)
	require.NoError(t, err)
	encodedValue, err := json.Marshal(value)
	require.NoError(t, err)
	require.Equal(t, byte('}'), payload[len(payload)-1])
	result := append([]byte(nil), payload[:len(payload)-1]...)
	result = append(result, ',')
	result = append(result, encodedName...)
	result = append(result, ':')
	result = append(result, encodedValue...)
	return append(result, '}')
}

func duplicateDestinationAccessMode(t *testing.T, payload []byte, modeField string) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(payload, &fields))
	access := fields["destination_access"]
	require.NotEmpty(t, access)
	replacement := appendDestinationMetadataField(t, access, modeField, destinationaccess.Enabled)
	replacement = appendDestinationMetadataField(t, replacement, "reason", "")
	return bytes.Replace(payload, access, replacement, 1)
}

func requireAmbiguousDestinationRecoveryRefused(t *testing.T, cfg Config) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, ".record-orphan"), []byte("preserve evidence"), 0600))
	before := snapshotSpoolFiles(t, cfg.Directory)
	_, _, err := PreflightDestination(cfg)
	if err == nil {
		t.Error("preflight resolved ambiguous destination authority or access by field order")
	}
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	reopened, err := Open(cfg)
	if reopened != nil {
		if err == nil {
			t.Errorf("recovery accepted ambiguous metadata: access=%+v", reopened.Status().DestinationAccess)
		}
		require.NoError(t, reopened.Close())
	}
	require.Error(t, err, "recovery must refuse before repair, checkpoint or orphan collection")
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
}

func TestDestinationMetadataAmbiguousManifestRefusesBeforeRecovery(t *testing.T) {
	for _, kind := range []string{"mode", "case_alias", "access", "version", "binding"} {
		t.Run(kind, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			cfg.CheckpointEvery = 1 // Retain a complete real checkpoint with no later transaction masking its fields.
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 1))
			require.NoError(t, err)
			if kind != "binding" {
				require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			}
			blocked := s.Status().DestinationAccess
			require.NoError(t, s.Close())
			path := filepath.Join(cfg.Directory, manifestFileName)
			payload, err := os.ReadFile(path)
			require.NoError(t, err)
			switch kind {
			case "mode":
				payload = duplicateDestinationAccessMode(t, payload, "mode")
			case "case_alias":
				payload = duplicateDestinationAccessMode(t, payload, "MODE")
			case "access":
				blocked.Mode, blocked.Reason = destinationaccess.Enabled, ""
				payload = appendDestinationMetadataField(t, payload, "destination_access", blocked)
			case "version":
				payload = appendDestinationMetadataField(t, payload, "version", accessManifestVersion)
			case "binding":
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(payload, &fields))
				policy := fields["session_policy"]
				require.NotEmpty(t, policy)
				cfg.DestinationID = "receiver-b"
				replacement := appendDestinationMetadataField(t, policy, "destination_id", cfg.DestinationID)
				payload = bytes.Replace(payload, policy, replacement, 1)
			}
			require.NoError(t, os.WriteFile(path, payload, 0600))
			requireAmbiguousDestinationRecoveryRefused(t, cfg)
		})
	}
}

func TestDestinationMetadataAmbiguousJournalRefusesBeforeRecovery(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	// A further access decision is a real journal transaction in the access-bearing format.
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	generation := s.generation
	require.NoError(t, s.Close())
	path := journalPath(cfg.Directory, generation)
	payload, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Greater(t, len(payload), 20+journalFrameHeaderSize)
	result := append([]byte(nil), payload[:20]...)
	for offset := 20; offset < len(payload); {
		header := append([]byte(nil), payload[offset:offset+journalFrameHeaderSize]...)
		size := int(binary.BigEndian.Uint32(header[28:32]))
		start := offset + journalFrameHeaderSize
		transaction := duplicateDestinationAccessMode(t, payload[start:start+size], "mode")
		binary.BigEndian.PutUint32(header[28:32], uint32(len(transaction)))
		binary.BigEndian.PutUint32(header[32:36], crc32.ChecksumIEEE(header[:32]))
		result = append(result, header...)
		result = append(result, transaction...)
		result = binary.BigEndian.AppendUint32(result, crc32.ChecksumIEEE(transaction))
		offset = start + size + 4
	}
	require.NoError(t, os.WriteFile(path, result, 0600))
	requireAmbiguousDestinationRecoveryRefused(t, cfg)
}

func TestDestinationMetadataUniqueLegacyExtensionsRemainReadable(t *testing.T) {
	cfg := Config{Directory: t.TempDir(), CheckpointEvery: 1}
	s, err := Open(cfg)
	require.NoError(t, err)
	policy := sessionPolicy("legacy", "reliable", false)
	require.NoError(t, s.BindSessionPolicy(policy))
	original := batch("hunter", "legacy", 1, 1, 1)
	_, err = s.Enqueue(original)
	require.NoError(t, err)
	original = s.Batches()[0] // Compare the committed carrier, including the existing normalized loss stats.
	require.NoError(t, s.Close())
	path := filepath.Join(cfg.Directory, manifestFileName)
	payload, err := os.ReadFile(path)
	require.NoError(t, err)
	// Legacy metadata intentionally permits unknown extensions, nested arrays,
	// null and repeated names in different objects. None is an ambiguous field.
	extension := []any{nil, json.Number("1e1000"), map[string]any{"mode": "one"}, map[string]any{"mode": "two"}}
	payload = appendDestinationMetadataField(t, payload, "legacy_extension", extension)
	require.NoError(t, os.WriteFile(path, payload, 0600))
	_, _, err = PreflightDestination(cfg)
	require.NoError(t, err)
	reopened, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	saved, known := reopened.SessionPolicy()
	require.True(t, known)
	require.Equal(t, policy, saved)
	require.Len(t, reopened.Batches(), 1)
	require.True(t, proto.Equal(original, reopened.Batches()[0]))
}

func TestDestinationMetadataRejectsEscapedAndUnicodeFieldAliases(t *testing.T) {
	for _, payload := range []string{
		`{"version":1,"ver\u0073ion":2}`,
		`{"session_policy":{},"ſeſſion_policy":{}}`,
		`{"destination_access":{"mode":"blocked","MODE":"enabled"}}`,
	} {
		var target manifest
		require.ErrorContains(t, decodeStorageMetadata([]byte(payload), &target), "duplicate event spool metadata field")
	}
}
