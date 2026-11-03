package capture

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestStartupErrorRetainsCauseWithoutPublishingBackendText(t *testing.T) {
	for _, test := range []struct {
		name, detail string
		cause        error
	}{
		{name: "permission", detail: "permission denied", cause: &os.PathError{Op: "open", Path: "SECRET", Err: os.ErrPermission}},
		{name: "missing", detail: "source does not exist", cause: &os.PathError{Op: "open", Path: "SECRET", Err: os.ErrNotExist}},
		{name: "cancelled", detail: "cancelled", cause: fmt.Errorf("SECRET: %w", context.Canceled)},
		{name: "deadline", detail: "deadline exceeded", cause: fmt.Errorf("SECRET: %w", context.DeadlineExceeded)},
		{name: "libpcap-permission", detail: "permission denied", cause: errors.New("Permission Denied")},
		{name: "libpcap-missing", detail: "source does not exist", cause: errors.New("No Such Device")},
		{name: "libpcap-down", detail: "interface is not up", cause: errors.New("Interface Not Up")},
		{name: "unknown-backend", detail: "setup failed", cause: errors.New("SECRET backend/configuration details")},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := newStartupError("eth-test", "open interface", test.cause)
			require.ErrorIs(t, err, test.cause)
			require.Contains(t, err.Error(), "eth-test")
			require.Contains(t, err.Error(), "open interface")
			require.Contains(t, err.Error(), test.detail)
			require.NotContains(t, err.Error(), "SECRET")
			var sourceErr *StartupError
			require.ErrorAs(t, err, &sourceErr)
			require.Equal(t, "eth-test", sourceErr.Source)
		})
	}
}

func TestReadinessConfigurationFailureRetainsValidationCause(t *testing.T) {
	t.Setenv("LIPPYCAT_IPV4_DEFRAG_MAX_DATAGRAMS", "SECRET")
	buffer := NewPacketBuffer(t.Context(), 1)
	defer buffer.Close()
	var reported error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{nil}, "", buffer, func(_ []layers.LinkType, err error) { reported = err })
	require.ErrorContains(t, reported, "invalid reassembly configuration")
	require.NotContains(t, reported.Error(), "SECRET")
	var startup *StartupError
	require.ErrorAs(t, reported, &startup)
	require.ErrorContains(t, errors.Unwrap(startup), "ipv4_defrag.max_datagrams")
	for cause := reported; cause != nil; cause = errors.Unwrap(cause) {
		require.NotContains(t, cause.Error(), "SECRET", "strict validation must not retain supplied content in the diagnostic chain")
	}
}
