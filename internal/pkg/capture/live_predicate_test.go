package capture

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type unqualifiedCaptureOpener struct{ opened bool }

func (s *unqualifiedCaptureOpener) SetHandle() error            { s.opened = true; return nil }
func (*unqualifiedCaptureOpener) Handle() (*pcap.Handle, error) { return nil, errors.New("no handle") }
func (*unqualifiedCaptureOpener) Name() string                  { return "unqualified" }

func TestStrictCaptureRefusesUnknownOpenerBeforeOpening(t *testing.T) {
	src := &unqualifiedCaptureOpener{}
	require.Error(t, openCaptureSource(src, &bpfutil.Predicate{}, nil))
	require.False(t, src.opened)
	require.NoError(t, openCaptureSource(src, nil, nil))
	require.True(t, src.opened)
}

type kernelOpeningFixture struct {
	unqualifiedCaptureOpener
	kernelOpened bool
}

func (f *kernelOpeningFixture) SetKernelHandle() error { f.kernelOpened = true; return nil }

func TestPhysicalCaptureRejectsConflictingInstallerBeforeOpening(t *testing.T) {
	f := &kernelOpeningFixture{}
	installer := testFilterInstaller{}
	err := openCaptureSource(f, &bpfutil.Predicate{All: []string{"udp"}}, installer)
	require.ErrorIs(t, err, ErrKernelPolicyInstallerConflict)
	require.False(t, f.kernelOpened)
	require.False(t, f.opened)
	require.NoError(t, openCaptureSource(f, &bpfutil.Predicate{}, installer))
	require.True(t, f.opened)
	require.False(t, f.kernelOpened)
}

func TestFileUnderLiveCapturePreservesIndependentTruncatedAlternatives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "truncated.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriter(f)
	require.NoError(t, w.WriteFileHeader(64, layers.LinkTypeEthernet))
	for _, b := range []byte{9, 7} {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: 1, Length: 120}, []byte{b}))
	}
	require.NoError(t, f.Close())
	h, err := pcap.OpenOffline(path)
	require.NoError(t, err)
	defer h.Close()
	options := CaptureOptions{LivePredicate: &bpfutil.Predicate{All: []string{"greater 100"}, Any: []string{"ether[31] = 3", "ether[0] = 7"}}}
	other := options.Clone()
	other.LivePredicate.Any[1] = "ether[0] = 9"
	require.NotEqual(t, options.LivePredicate.Any, other.LivePredicate.Any)
	attachment, err := prepareCaptureFilter(t.Context(), h, "synthetic", "", nil, &options)
	require.NoError(t, err)
	require.Nil(t, attachment)
	src := filteredFileSource{context.Background(), h, options.filePredicate}
	data, ci, err := src.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, []byte{7}, data)
	require.Equal(t, 120, ci.Length)
	require.Equal(t, 1, ci.CaptureLength)
	_, _, err = src.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
