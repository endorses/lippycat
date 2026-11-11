package voip

import (
	"bufio"
	"io"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func TestSIPReplayReaderFlattensBufferedAndPendingBytes(t *testing.T) {
	r := &sipReplayReader{base: strings.NewReader("base"), pending: []byte(strings.Repeat("p", 5000))}
	b := bufio.NewReader(r)
	_, err := b.ReadByte()
	require.NoError(t, err)
	require.NoError(t, r.prepend(b, []byte("rewound")))
	got, err := io.ReadAll(b)
	require.NoError(t, err)
	require.Equal(t, "rewound"+strings.Repeat("p", 4999)+"base", string(got))
	require.Nil(t, r.pending)
}

func TestSIPReplayReaderRejectsExcessBeforeReplacingPrefix(t *testing.T) {
	r := &sipReplayReader{base: strings.NewReader("base"), pending: []byte("retained")}
	b := bufio.NewReader(r)
	require.ErrorIs(t, r.prepend(b, make([]byte, maxSIPHeaderLineLength+b.Size())), sipretention.ErrTooLarge)
	require.Equal(t, "retained", string(r.pending))
}
