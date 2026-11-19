package eventspool

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func boundConfig(directory string) Config {
	return Config{Directory: directory, DestinationID: "receiver-a", AuthoritySPKIFingerprint: strings.Repeat("ab", 32)}
}
func boundPolicy(session string) SessionPolicy {
	p := sessionPolicy(session, "reliable", false)
	p.Version = 2
	p.DestinationID = "receiver-a"
	p.AuthoritySPKIFingerprint = strings.Repeat("ab", 32)
	return p
}

func TestExpectedDestinationValidationPrecedesDirectoryCreation(t *testing.T) {
	for _, alter := range []func(*Config){func(c *Config) { c.DestinationID = "" }, func(c *Config) { c.AuthoritySPKIFingerprint = "" }, func(c *Config) { c.AuthoritySPKIFingerprint = strings.Repeat("AB", 32) }, func(c *Config) { c.DestinationID = "two receivers" }, func(c *Config) { c.DestinationID = "récepteur" }} {
		cfg := boundConfig(filepath.Join(t.TempDir(), "absent"))
		alter(&cfg)
		_, err := Open(cfg)
		require.Error(t, err)
		require.NoDirExists(t, cfg.Directory)
	}
}

func TestBoundRecoveryRefusalPrecedesJournalRepairAndCleanup(t *testing.T) {
	for _, kind := range []string{"wrong_destination", "wrong_key", "unconfigured"} {
		t.Run(kind, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			s, err := Open(cfg)
			require.NoError(t, err)
			policy := boundPolicy("session")
			require.NoError(t, s.BindSessionPolicy(policy))
			original := batch("hunter", "session", 1, 1, 2)
			_, err = s.Enqueue(original)
			require.NoError(t, err)
			original = proto.Clone(s.records[0].batch).(*eventsv1.ProtocolEventBatch)
			require.NoError(t, s.MarkOffered("hunter", "session", 1))
			_, err = s.RetainLosses(ownRangeLoss(batch("hunter", "session", 2, 3, 4)))
			require.NoError(t, err)
			generation := s.generation
			require.NoError(t, s.Close())
			journal := journalPath(cfg.Directory, generation)
			f, err := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0600)
			require.NoError(t, err)
			_, err = f.Write([]byte{1, 2, 3})
			require.NoError(t, err)
			require.NoError(t, f.Close())
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, ".record-orphan"), []byte("preserve on refusal"), 0600))
			before := snapshotSpoolFiles(t, cfg.Directory)
			wrong := cfg
			switch kind {
			case "wrong_destination":
				wrong.DestinationID = "receiver-b"
			case "wrong_key":
				wrong.AuthoritySPKIFingerprint = strings.Repeat("cd", 32)
			case "unconfigured":
				wrong.DestinationID = ""
				wrong.AuthoritySPKIFingerprint = ""
			}
			mutations := 0
			fs := defaultFS()
			fs.openFile = func(string, int, os.FileMode) (spoolFile, error) {
				mutations++
				return nil, errors.New("unexpected recovery write")
			}
			fs.createTemp = func(string, string) (spoolFile, error) {
				mutations++
				return nil, errors.New("unexpected recovery publication")
			}
			fs.remove = func(string) error { mutations++; return errors.New("unexpected recovery cleanup") }
			fs.syncDir = func(string) error { mutations++; return errors.New("unexpected recovery sync") }
			wrong.fs = fs
			_, err = Open(wrong)
			require.ErrorIs(t, err, ErrDestinationBinding)
			require.Zero(t, mutations)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
			recovered, err := Open(cfg)
			require.NoError(t, err)
			defer recovered.Close()
			gotPolicy, ok := recovered.SessionPolicy()
			require.True(t, ok)
			require.Equal(t, policy, gotPolicy)
			offered, err := recovered.OfferedThrough("hunter", "session")
			require.NoError(t, err)
			require.EqualValues(t, 1, offered)
			require.Len(t, recovered.records, 1)
			require.True(t, proto.Equal(original, recovered.records[0].batch))
			require.True(t, proto.Equal(recovered.pendingLosses[0], ownRangeLoss(batch("hunter", "session", 2, 3, 4))[0]))
			require.EqualValues(t, len(before[filepath.Base(journal)])-3, fileSize(t, journal))
		})
	}
}
func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	s, err := os.Stat(path)
	require.NoError(t, err)
	return s.Size()
}

func TestLegacyBacklogDestinationRefusalIsBytePreserving(t *testing.T) {
	for _, kind := range []string{"records", "losses", "record_only_legacy"} {
		t.Run(kind, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			if kind == "record_only_legacy" {
				payload, err := proto.Marshal(batch("hunter", "legacy", 1, 1, 1))
				require.NoError(t, err)
				writeRawRecord(t, filepath.Join(cfg.Directory, "legacy"+recordExtension), uint64(len(payload)), payload)
			} else {
				s, err := Open(Config{Directory: cfg.Directory})
				require.NoError(t, err)
				require.NoError(t, s.BindSessionPolicy(sessionPolicy("legacy", "reliable", false)))
				if kind == "records" {
					_, err = s.Enqueue(batch("hunter", "legacy", 1, 1, 1))
				} else {
					_, err = s.RetainLosses(ownRangeLoss(batch("hunter", "legacy", 1, 1, 1)))
				}
				require.NoError(t, err)
				journal := journalPath(cfg.Directory, s.generation)
				require.NoError(t, s.Close())
				f, err := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0600)
				require.NoError(t, err)
				_, err = f.Write([]byte{1})
				require.NoError(t, err)
				require.NoError(t, f.Close())
			}
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, ".manifest-orphan"), []byte("legacy evidence"), 0600))
			before := snapshotSpoolFiles(t, cfg.Directory)
			_, err := Open(cfg)
			require.ErrorIs(t, err, ErrLegacyDestinationUnbound)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		})
	}
}

func TestEmptyLegacyUpgradeAndDrainedBindingAreImmutable(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	legacy, err := Open(Config{Directory: cfg.Directory})
	require.NoError(t, err)
	require.NoError(t, legacy.BindSessionPolicy(sessionPolicy("legacy", "reliable", false)))
	_, err = legacy.Enqueue(batch("hunter", "legacy", 1, 1, 1))
	require.NoError(t, err)
	require.NoError(t, legacy.Ack("hunter", "legacy", 1))
	require.NoError(t, legacy.Close())
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("bound")))
	m, err := readManifest(filepath.Join(cfg.Directory, manifestFileName))
	require.NoError(t, err)
	require.Equal(t, destinationManifestVersion, m.Version, "old version-one readers must reject this checkpoint")
	journal, err := os.ReadFile(journalPath(cfg.Directory, m.Generation))
	require.NoError(t, err)
	require.Equal(t, destinationManifestVersion, binary.BigEndian.Uint32(journal[8:12]), "old readers must also reject its journal")
	_, err = s.Enqueue(batch("hunter", "bound", 1, 1, 1))
	require.NoError(t, err)
	require.NoError(t, s.MarkOffered("hunter", "bound", 1))
	require.NoError(t, s.AckOffered("hunter", "bound", 1))
	before := snapshotSpoolFiles(t, cfg.Directory)
	for _, p := range []SessionPolicy{sessionPolicy("new", "reliable", false), func() SessionPolicy { p := boundPolicy("new"); p.DestinationID = "receiver-b"; return p }(), func() SessionPolicy {
		p := boundPolicy("new")
		p.AuthoritySPKIFingerprint = strings.Repeat("cd", 32)
		return p
	}()} {
		require.ErrorIs(t, s.ResetSession(p), ErrDestinationBinding)
		require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	}
	require.NoError(t, s.ResetSession(boundPolicy("next")))
	require.NoError(t, s.Close())
	reopened, err := Open(cfg)
	require.NoError(t, err)
	defer reopened.Close()
	p, ok := reopened.SessionPolicy()
	require.True(t, ok)
	require.Equal(t, boundPolicy("next"), p)
}

func TestDestinationUpgradeCheckpointFailurePreservesRecoverableOwner(t *testing.T) {
	for _, kind := range []string{"manifest_rename", "manifest_sync"} {
		t.Run(kind, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			s, err := Open(cfg)
			require.NoError(t, err)
			before := snapshotSpoolFiles(t, cfg.Directory)
			fs := defaultFS()
			if kind == "manifest_rename" {
				rename := fs.rename
				fs.rename = func(from, to string) error {
					if filepath.Base(to) == manifestFileName {
						return errors.New("injected upgrade checkpoint rename")
					}
					return rename(from, to)
				}
			} else {
				syncs := 0
				fs.syncDir = func(path string) error {
					syncs++
					if syncs == 2 {
						return errors.New("injected upgrade checkpoint sync")
					}
					return syncDirectory(path)
				}
			}
			s.fs = fs
			err = s.BindSessionPolicy(boundPolicy("bound"))
			require.Error(t, err)
			if kind == "manifest_rename" {
				require.False(t, s.Status().DurabilityUncertain)
				_, bound := s.SessionPolicy()
				require.False(t, bound)
				require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
			} else {
				require.ErrorIs(t, err, ErrDurabilityUncertain)
				require.True(t, s.Status().DurabilityUncertain)
				require.ErrorIs(t, s.ResetSession(boundPolicy("next")), ErrDurabilityUncertain)
			}
			require.NoError(t, s.Close())
			if kind == "manifest_sync" {
				wrong := cfg
				wrong.DestinationID = "receiver-b"
				files := snapshotSpoolFiles(t, cfg.Directory)
				_, err = Open(wrong)
				require.ErrorIs(t, err, ErrDestinationBinding)
				require.Equal(t, files, snapshotSpoolFiles(t, cfg.Directory))
			}
			reopened, err := Open(cfg)
			require.NoError(t, err)
			defer reopened.Close()
			if kind == "manifest_rename" {
				require.NoError(t, reopened.BindSessionPolicy(boundPolicy("bound")))
			}
			policy, ok := reopened.SessionPolicy()
			require.True(t, ok)
			require.Equal(t, boundPolicy("bound"), policy)
		})
	}
}

func TestBoundJournalCannotRelabelDestination(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	_, err = s.Enqueue(batch("hunter", "session", 1, 1, 1))
	require.NoError(t, err)
	generation := s.generation
	require.NoError(t, s.Close())
	path := journalPath(cfg.Directory, generation)
	payload, err := os.ReadFile(path)
	require.NoError(t, err)
	// Equal-length substitution preserves frame lengths; repair both CRCs so
	// rejection proves immutable binding validation rather than checksum failure.
	replacement := []byte(strings.ReplaceAll(string(payload), "receiver-a", "receiver-b"))
	require.NotEqual(t, payload, replacement)
	repairJournalChecksums(t, replacement)
	require.NoError(t, os.WriteFile(path, replacement, 0600))
	before := snapshotSpoolFiles(t, cfg.Directory)
	_, err = Open(cfg)
	require.ErrorIs(t, err, ErrDestinationBinding)
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
}

func TestDestinationPolicyVersionCannotBeHiddenInLegacyStorage(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	require.NoError(t, s.Close())
	path := filepath.Join(cfg.Directory, manifestFileName)
	payload, err := os.ReadFile(path)
	require.NoError(t, err)
	var m manifest
	require.NoError(t, json.Unmarshal(payload, &m))
	m.Version = manifestVersion
	payload, err = json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, payload, 0600))
	before := snapshotSpoolFiles(t, cfg.Directory)
	_, err = Open(cfg)
	require.ErrorContains(t, err, "versions disagree")
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
}

func repairJournalChecksums(t *testing.T, payload []byte) {
	t.Helper()
	for offset := 20; offset < len(payload); {
		require.GreaterOrEqual(t, len(payload)-offset, journalFrameHeaderSize+4)
		header := payload[offset : offset+journalFrameHeaderSize]
		length := int(binary.BigEndian.Uint32(header[28:32]))
		end := offset + journalFrameHeaderSize + length
		require.LessOrEqual(t, end+4, len(payload))
		binary.BigEndian.PutUint32(header[32:36], crc32.ChecksumIEEE(header[:32]))
		binary.BigEndian.PutUint32(payload[end:end+4], crc32.ChecksumIEEE(payload[offset+journalFrameHeaderSize:end]))
		offset = end + 4
	}
}

func TestBoundACKUncertaintyRetainsExactLossOfferAndCustody(t *testing.T) {
	for _, kind := range []string{"partial_write", "sync"} {
		t.Run(kind, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			require.NoError(t, s.MarkOffered("hunter", "session", 1))
			losses := ownRangeLoss(batch("hunter", "session", 2, 3, 4))
			_, err = s.RetainLosses(losses)
			require.NoError(t, err)
			victim := s.records[0].path
			fs := defaultFS()
			open := fs.openFile
			fs.openFile = func(path string, flags int, mode os.FileMode) (spoolFile, error) {
				f, err := open(path, flags, mode)
				if err != nil {
					return nil, err
				}
				if kind == "sync" {
					return &faultFile{spoolFile: f, sync: func() error { return errors.New("injected bound ACK sync") }}, nil
				}
				return &faultFile{spoolFile: f, write: func(p []byte) (int, error) {
					n, err := f.Write(p[:len(p)/2])
					return n, errors.Join(io.ErrShortWrite, err)
				}}, nil
			}
			s.fs = fs
			require.ErrorIs(t, s.AckOffered("hunter", "session", 1), ErrDurabilityUncertain)
			require.FileExists(t, victim)
			require.NoError(t, s.Close())
			before := snapshotSpoolFiles(t, cfg.Directory)
			wrong := cfg
			wrong.DestinationID = "receiver-b"
			_, err = Open(wrong)
			require.ErrorIs(t, err, ErrDestinationBinding)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
			require.FileExists(t, victim)
			recovered, err := Open(cfg)
			require.NoError(t, err)
			defer recovered.Close()
			offered, err := recovered.OfferedThrough("hunter", "session")
			require.NoError(t, err)
			require.EqualValues(t, 1, offered)
			require.Len(t, recovered.pendingLosses, 1)
			require.True(t, proto.Equal(losses[0], recovered.pendingLosses[0]))
			policy, ok := recovered.SessionPolicy()
			require.True(t, ok)
			require.Equal(t, boundPolicy("session"), policy)
			if kind == "sync" {
				require.Empty(t, recovered.records)
				require.NoFileExists(t, victim)
				require.EqualValues(t, 1, recovered.retiredBatchSequence)
			} else {
				require.Len(t, recovered.records, 1)
				require.FileExists(t, victim)
				require.Zero(t, recovered.retiredBatchSequence)
			}
		})
	}
}
