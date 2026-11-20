package packetspool

import (
	"errors"
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// OpenForAdministration opens only a previously initialized sender store. It
// never provisions a missing directory or applies age expiry. The normal Open
// path revalidates identity and custody under its exclusive descriptor owner.
func OpenForAdministration(config Config) (*Spool, error) {
	config.MaxAge = 0
	var err error
	config, err = config.Validate()
	if err != nil {
		return nil, err
	}
	dir, err := securestore.OpenDir(config.Directory)
	if err != nil {
		return nil, fmt.Errorf("open existing packet spool administration directory: %w", err)
	}
	for _, name := range []string{identityName, stateName} {
		if _, err := dir.FileIdentity(name); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				err = errors.Join(ErrNotInitialized, err)
			}
			return nil, errors.Join(fmt.Errorf("inspect existing packet spool: %w", err), dir.Close())
		}
	}
	if err := dir.Close(); err != nil {
		return nil, err
	}
	return Open(config)
}
