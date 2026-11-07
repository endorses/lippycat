//go:build hunter || all

package capture

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagerOwnsReadTimeoutRequest(t *testing.T) {
	ms := 350
	manager := New(Config{ReadTimeoutMS: &ms}, t.Context())
	ms = 900
	require.Equal(t, 350, *manager.captureOptions.ReadTimeoutMS)
	require.Nil(t, New(Config{}, t.Context()).captureOptions.ReadTimeoutMS)
}
