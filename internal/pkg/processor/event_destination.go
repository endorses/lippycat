//go:build processor || tap || all

package processor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

const eventDestinationFile = "processor-events.destination"

type ingressDestination struct {
	Version       uint32 `json:"version"`
	DestinationID string `json:"destination_id"`
}

// preflightIngressDestination is observational: a refused owner must not create,
// truncate, repair or remove any retained object. Repeat under exclusive ownership
// before binding, so the initial pre-open check is never the authority to mutate.
func preflightIngressDestination(path, id string) error {
	if id != "" {
		if err := eventdest.ValidateDestination(id); err != nil {
			return err
		}
	}
	read := func(name string) ([]byte, error) {
		info, err := os.Stat(filepath.Join(path, name))
		if err != nil {
			return nil, err
		}
		if id == "" {
			return os.ReadFile(filepath.Join(path, name))
		}
		return securestore.ReadFile(filepath.Join(path, name), info.Size())
	}
	bound := false
	boundSessions := 0
	payload, err := read("processor-events.checkpoint")
	if err == nil {
		var checkpoint durableIngressCheckpoint
		if err = json.Unmarshal(payload, &checkpoint); err != nil {
			return fmt.Errorf("decode event ingress checkpoint: %w", err)
		}
		if checkpoint.Version == 3 {
			if err := validateBoundIngressCheckpoint(payload); err != nil {
				return err
			}
			if checkpoint.DestinationID != id || id == "" {
				return errors.New("event ingress WAL destination mismatch; restore its original configured destination")
			}
			if checkpoint.CustodyVersion != 1 && checkpoint.CustodyVersion != 2 {
				return errors.New("invalid bound event ingress custody version")
			}
			bound = true
			boundSessions = len(checkpoint.Sessions)
		} else {
			if checkpoint.Version != 0 && checkpoint.Version != 1 && checkpoint.Version != 2 {
				return errors.New("unsupported event ingress checkpoint version")
			}
			if checkpoint.DestinationID != "" || checkpoint.CustodyVersion != 0 {
				return errors.New("invalid legacy event ingress destination fields")
			}
			if id != "" {
				sessions := checkpoint.Sessions
				if checkpoint.Version == 0 {
					legacy, e := loadLegacyIngressCheckpoint(payload)
					if e != nil {
						return e
					}
					if len(legacy) != 0 {
						return legacyIngressDestinationError()
					}
				}
				if len(sessions) != 0 {
					return legacyIngressDestinationError()
				}
			}
		}
		if _, err := (&eventWAL{dir: path, destinationID: id}).loadCheckpoint(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	payload, err = read(eventDestinationFile)
	completedBinding := false
	if err == nil {
		binding, e := decodeIngressDestination(payload)
		if e != nil {
			return e
		}
		if binding.DestinationID != id {
			return errors.New("event ingress WAL destination mismatch; restore its original configured destination")
		}
		completedBinding = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// The sidecar is published only after the version-three checkpoint and
	// WAL header are durable. It distinguishes corruption of an initialized
	// store from a checkpoint-only interrupted first header publication.
	if completedBinding && !bound {
		return errors.New("bound event ingress checkpoint is missing or incompatible; preserve directory")
	}
	if bound {
		f, e := os.Open(filepath.Join(path, "processor-events.wal"))
		if errors.Is(e, os.ErrNotExist) {
			return errors.New("bound event ingress WAL is missing; preserve directory")
		}
		if e != nil {
			return e
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil {
			return e
		}
		if info.Size() == 0 {
			if boundSessions != 0 || completedBinding {
				return errors.New("bound event ingress WAL header is missing; preserve directory")
			}
			return nil
		}
		expected := boundIngressWALHeader(id)
		header := make([]byte, len(expected))
		if _, e = io.ReadFull(f, header); e != nil || !bytes.Equal(header, expected) {
			return errors.New("invalid bound event ingress WAL header; preserve directory")
		}
		return nil
	}
	if id == "" {
		return nil
	}
	info, err := os.Stat(filepath.Join(path, "processor-events.wal"))
	if err == nil && info.Size() != 0 {
		return legacyIngressDestinationError()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	payload, err = read(filepath.Join("loss-receipts", lossReceiptFile))
	if err == nil {
		var snapshot lossReceiptSnapshot
		if err = json.Unmarshal(payload, &snapshot); err != nil {
			return err
		}
		if snapshot.Version != 2 {
			return errors.New("unsupported loss receipt storage version")
		}
		if len(snapshot.Reports) != 0 {
			return legacyIngressDestinationError()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
func legacyIngressDestinationError() error {
	return errors.New("legacy event ingress WAL has no authenticated destination; retain the old deployment to drain it or quarantine the directory unchanged")
}

// bindDestination commits the authoritative version-3 checkpoint first. Old
// readers reject it before WAL replay; the sidecar is supplementary only. A
// failed/uncertain publication never permits payload admission on this owner.
func (w *eventWAL) bindDestination(id string) (retErr error) {
	if err := preflightIngressDestination(w.dir, id); err != nil {
		return err
	}
	if id == "" {
		return nil
	}
	sessions, err := w.loadCheckpoint()
	if err != nil {
		return err
	}
	if err = w.checkpoint(sessions); err != nil {
		return fmt.Errorf("commit bound event ingress checkpoint (preserve directory on uncertain outcome): %w", err)
	}
	if w.size == 0 {
		header := boundIngressWALHeader(id)
		if int64(len(header)) > w.maxBytes-w.receiptBytes {
			return errors.New("bound event ingress WAL header exceeds configured byte limit")
		}
		if _, err = w.file.Write(header); err != nil {
			return fmt.Errorf("write bound WAL header (preserve directory): %w", err)
		}
		if err = w.file.Sync(); err != nil {
			return fmt.Errorf("sync bound WAL header (preserve directory): %w", err)
		}
		w.walHeaderSize = int64(len(header))
		w.size = w.walHeaderSize
	}
	dir, err := securestore.OpenDir(w.dir)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()
	encoded, err := dir.Read(eventDestinationFile, 1024)
	if err == nil {
		_, err = decodeIngressDestination(encoded)
		return err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	encoded, err = json.Marshal(ingressDestination{Version: 1, DestinationID: id})
	if err != nil {
		return err
	}
	if _, err = dir.Replace(eventDestinationFile, encoded); err != nil {
		return fmt.Errorf("commit event ingress destination (preserve directory on uncertain outcome): %w", err)
	}
	return nil
}
func decodeIngressDestination(encoded []byte) (ingressDestination, error) {
	var result ingressDestination
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return result, errors.New("invalid event ingress destination metadata")
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return result, err
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return result, errors.New("duplicate event ingress destination field")
		}
		seen[key] = true
		switch key {
		case "version":
			err = decoder.Decode(&result.Version)
		case "destination_id":
			err = decoder.Decode(&result.DestinationID)
		default:
			return result, errors.New("unknown event ingress destination field")
		}
		if err != nil {
			return result, err
		}
	}
	if _, err = decoder.Token(); err != nil {
		return result, err
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		return result, errors.New("trailing event ingress destination metadata")
	}
	if result.Version != 1 || !seen["destination_id"] {
		return result, errors.New("unsupported event ingress destination version")
	}
	if err = eventdest.ValidateDestination(result.DestinationID); err != nil {
		return result, err
	}
	return result, nil
}

// Its first length is invalid to all legacy WAL readers, even without a checkpoint.
func boundIngressWALHeader(id string) []byte {
	header := make([]byte, 12+len(id))
	copy(header[4:8], []byte("LEW3"))
	binary.BigEndian.PutUint32(header[8:12], uint32(len(id)))
	copy(header[12:], id)
	return header
}

// The ownership envelope has a closed, unambiguous top-level representation.
func validateBoundIngressCheckpoint(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("invalid bound ingress checkpoint")
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return errors.New("duplicate bound ingress checkpoint field")
		}
		seen[key] = true
		switch key {
		case "version", "destination_id", "custody_version", "sessions":
		default:
			return errors.New("unknown bound ingress checkpoint field")
		}
		var value json.RawMessage
		if err = decoder.Decode(&value); err != nil {
			return err
		}
	}
	if _, err = decoder.Token(); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing bound ingress checkpoint")
	}
	for _, key := range []string{"version", "destination_id", "custody_version", "sessions"} {
		if !seen[key] {
			return errors.New("incomplete bound ingress checkpoint")
		}
	}
	return nil
}
