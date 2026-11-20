package email

import (
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

// ConfiguredReaderResources resolves standalone mail reader limits before
// opening capture or output resources. Explicit zero is invalid; only omitted
// configuration selects the defaults.
func ConfiguredReaderResources() (ReaderResourceConfig, error) {
	v := viper.GetViper()
	d := DefaultReaderResourceConfig()
	sessions, err := (cmdutil.Uint64Setting{Key: "email.reader.max_sessions", Environment: "LIPPYCAT_EMAIL_READER_MAX_SESSIONS", Default: uint64(d.MaxSessions)}).Resolve(v, nil)
	if err != nil {
		return ReaderResourceConfig{}, err
	}
	if sessions > uint64(math.MaxInt) {
		return ReaderResourceConfig{}, fmt.Errorf("email.reader.max_sessions must fit the platform int range")
	}
	bytes, err := (cmdutil.Uint64Setting{Key: "email.reader.max_bytes", Environment: "LIPPYCAT_EMAIL_READER_MAX_BYTES", Default: d.MaxBytes}).Resolve(v, nil)
	if err != nil {
		return ReaderResourceConfig{}, err
	}
	sessionBytes, err := (cmdutil.Uint64Setting{Key: "email.reader.max_session_bytes", Environment: "LIPPYCAT_EMAIL_READER_MAX_SESSION_BYTES", Default: d.MaxSessionBytes}).Resolve(v, nil)
	if err != nil {
		return ReaderResourceConfig{}, err
	}
	for _, setting := range []struct {
		key  string
		zero bool
	}{{"max_sessions", sessions == 0}, {"max_bytes", bytes == 0}, {"max_session_bytes", sessionBytes == 0}} {
		if setting.zero {
			return ReaderResourceConfig{}, fmt.Errorf("email.reader.%s must be positive", setting.key)
		}
	}
	return (ReaderResourceConfig{MaxSessions: int(sessions), MaxBytes: bytes, MaxSessionBytes: sessionBytes}).Normalize()
}
