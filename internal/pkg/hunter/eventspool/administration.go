package eventspool

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// OpenForAdministration owns an existing bound store without provisioning,
// migrating or rebinding it. Recovery may settle an earlier committed mutation;
// administration never applies age expiry. The caller must join every producer
// and sender before opening, and close this owner before restarting them.
// An optional pure policy validator runs under ownership before recovery I/O.
// It must return promptly and must not attempt to reopen or mutate this store.
func OpenForAdministration(config Config, validate ...func(SessionPolicy) error) (*Spool, error) {
	if len(validate) > 1 {
		return nil, errors.New("event spool administration accepts one policy validator")
	}
	var validator func(SessionPolicy) error
	if len(validate) == 1 {
		validator = validate[0]
	}
	config.MaxAge = 0
	return openSpool(config, true, validator)
}

type administrationOwner struct {
	anchor *securestore.Dir
	root   *os.Root
}

func (a *administrationOwner) close() error {
	return errors.Join(a.root.Close(), a.anchor.Close())
}

func validateAdministrationDirectory(config Config) error {
	if config.DestinationID == "" || config.AuthoritySPKIFingerprint == "" {
		return ErrDestinationBinding
	}
	dir, err := securestore.OpenDir(config.Directory)
	if err != nil {
		return fmt.Errorf("open existing event spool administration directory: %w", err)
	}
	return dir.Close()
}

func (s *Spool) prepareAdministration(validate func(SessionPolicy) error) error {
	anchor, err := securestore.OpenDir(s.config.Directory)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(s.config.Directory)
	if err != nil {
		return errors.Join(err, anchor.Close())
	}
	s.administration = &administrationOwner{anchor: anchor, root: root}
	if err := s.checkAdministrationOwnership(); err != nil {
		return err
	}
	locked, err := s.lock.Stat()
	if err != nil {
		return err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(locked, opened) {
		return errors.Join(errors.New("event spool administration directory changed while opening"), err)
	}
	// Refuse missing/legacy/unbound metadata before load can migrate, repair,
	// sync or collect records. Re-read after acquiring the directory flock.
	m, err := readManifest(filepath.Join(s.config.Directory, manifestFileName))
	if err != nil {
		return fmt.Errorf("read existing bound event spool: %w", err)
	}
	resolved, _, err := s.resolveJournal(m)
	if err != nil {
		return err
	}
	if resolved.SessionPolicy == nil || resolved.SessionPolicy.Version != 2 {
		return ErrLegacyDestinationUnbound
	}
	if err := s.validateRecoveredDestination(resolved.SessionPolicy, len(resolved.Records), len(resolved.PendingLosses)); err != nil {
		return err
	}
	if validate != nil {
		if err := validate(*resolved.SessionPolicy); err != nil {
			return err
		}
	}
	if err := s.checkAdministrationOwnership(); err != nil {
		return err
	}
	if s.config.fs == nil {
		s.fs = s.administrationFS()
	}
	return nil
}

// Called under mu, or during unpublished synchronous opening. Administration
// writes also use the anchored root, so a pathname replacement cannot redirect a
// checkpoint, unlink or rename into the successor directory after this check.
func (s *Spool) checkAdministrationOwnership() error {
	if s.lock == nil {
		return ErrClosed
	}
	var err error
	if s.administration != nil {
		var same bool
		same, err = s.administration.anchor.SameDirectoryPath(s.config.Directory)
		if err == nil && same {
			return nil
		}
	} else {
		var current, owned os.FileInfo
		current, err = os.Lstat(s.config.Directory)
		if err == nil {
			owned, err = s.lock.Stat()
			if err == nil && current.IsDir() && os.SameFile(current, owned) {
				return nil
			}
		}
	}
	s.uncertain = true
	return errors.Join(ErrDurabilityUncertain, errors.New("event spool administration directory ownership changed"), err)
}

type administrationFile struct {
	*os.File
	name string
}

func (f *administrationFile) Name() string { return f.name }

func (s *Spool) administrationName(path string) (string, error) {
	if filepath.Clean(filepath.Dir(path)) != filepath.Clean(s.config.Directory) {
		return "", errors.New("event spool administration path is outside its owner")
	}
	if err := s.checkAdministrationOwnership(); err != nil {
		return "", err
	}
	return filepath.Base(path), nil
}

func (s *Spool) administrationFS() *fsOps {
	root := s.administration.root
	return &fsOps{
		createTemp: func(directory, pattern string) (spoolFile, error) {
			if filepath.Clean(directory) != filepath.Clean(s.config.Directory) || strings.ContainsAny(pattern, `/\\`) {
				return nil, errors.New("invalid event spool administration temporary path")
			}
			if err := s.checkAdministrationOwnership(); err != nil {
				return nil, err
			}
			var suffix [16]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				return nil, fmt.Errorf("generate event spool temporary name: %w", err)
			}
			name := strings.TrimSuffix(pattern, "*") + hex.EncodeToString(suffix[:])
			file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
			if err != nil {
				return nil, err
			}
			return &administrationFile{file, filepath.Join(directory, name)}, nil
		},
		openFile: func(path string, flags int, mode os.FileMode) (spoolFile, error) {
			name, err := s.administrationName(path)
			if err != nil {
				return nil, err
			}
			entry, err := root.Lstat(name)
			if err != nil && !(errors.Is(err, os.ErrNotExist) && flags&os.O_CREATE != 0) {
				return nil, err
			}
			if entry != nil && !entry.Mode().IsRegular() {
				return nil, errors.New("event spool administration object is not regular")
			}
			file, err := root.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
			if err != nil {
				return nil, err
			}
			info, statErr := file.Stat()
			if statErr != nil || !info.Mode().IsRegular() || entry != nil && !os.SameFile(entry, info) {
				return nil, errors.Join(errors.New("event spool administration object is not regular"), statErr, file.Close())
			}
			if metadata, ok := info.Sys().(*syscall.Stat_t); !ok || metadata.Nlink != 1 || metadata.Uid != uint32(os.Geteuid()) {
				return nil, errors.Join(errors.New("event spool administration object must be user-owned without hardlinks"), file.Close())
			}
			return file, nil
		},
		rename: func(from, to string) error {
			source, err := s.administrationName(from)
			if err != nil {
				return err
			}
			target, err := s.administrationName(to)
			if err != nil {
				return err
			}
			return root.Rename(source, target)
		},
		remove: func(path string) error {
			name, err := s.administrationName(path)
			if err != nil {
				return err
			}
			return root.Remove(name)
		},
		syncDir: func(directory string) error {
			if filepath.Clean(directory) != filepath.Clean(s.config.Directory) {
				return errors.New("event spool administration sync outside owner")
			}
			if err := s.checkAdministrationOwnership(); err != nil {
				return err
			}
			file, err := root.Open(".")
			if err != nil {
				return err
			}
			return errors.Join(file.Sync(), file.Close())
		},
	}
}
