//go:build hunter || tap || all

package hunter

import (
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
)

var errHTTPSelectionPattern = errors.New("invalid HTTP selecting pattern")

func validateHTTPSelectionFilters(filters []*management.Filter) error {
	for _, f := range filters {
		if f == nil || !f.Enabled {
			continue
		}
		switch f.Type {
		case management.FilterType_FILTER_HTTP_HOST:
			if _, ok := httpcapture.CanonicalSelectionHost(f.Pattern, true); !ok {
				return errHTTPSelectionPattern
			}
		case management.FilterType_FILTER_HTTP_URL:
			if !httpcapture.ValidSelectionURLPattern(f.Pattern) {
				return errHTTPSelectionPattern
			}
		}
	}
	return nil
}
