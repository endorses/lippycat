package capture

import (
	"errors"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
)

// NormalizeLiveInterfaceNames expands the existing comma-separated entry
// spelling once. Names retain their exact bytes, including spaces; no current
// host lookup or inference supplies a different physical identity. Nil/empty
// input remains empty for callers that provide capture devices separately.
func NormalizeLiveInterfaceNames(entries []string) ([]string, error) {
	if entries == nil {
		return nil, nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		for _, name := range strings.Split(entry, ",") {
			if name == "" || strings.ContainsRune(name, 0) {
				return nil, invalidLiveInterfaceNames()
			}
			if _, err := observationscope.New(observationscope.Facts{InterfaceName: name}); err != nil {
				return nil, invalidLiveInterfaceNames()
			}
			names = append(names, name)
		}
	}
	return names, nil
}

func invalidLiveInterfaceNames() error {
	return errors.New("hunter.interfaces must contain non-empty, NUL-free UTF-8 capture names within the observation identity bound")
}
