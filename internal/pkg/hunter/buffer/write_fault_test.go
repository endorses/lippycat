//go:build hunter || all

package buffer

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

var errInjectedWrite = errors.New("injected partial write")
var errInjectedClose = errors.New("injected close failure")

// faultWriter wraps a real, exclusively created file so failed admission tests
// exercise the owner cleanup path as well as the return value of Write.
type faultWriter struct {
	*os.File
	calls       int
	failAt      int
	short       bool
	syncError   bool
	closeError  bool
	blockRemove bool
}

func (w *faultWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		n, err := w.File.Write(p[:len(p)/2])
		if err != nil {
			return n, err
		}
		if w.short {
			return n, nil
		}
		return n, errInjectedWrite
	}
	return w.File.Write(p)
}

func (w *faultWriter) Sync() error {
	if w.syncError {
		return errors.New("injected sync failure")
	}
	return w.File.Sync()
}

func (w *faultWriter) Close() error {
	err := w.File.Close()
	if w.blockRemove {
		// Replace this failed, unadmitted artifact with a nonempty directory. Real
		// unlink then fails without process-wide permission or syscall hooks.
		if removeErr := os.Remove(w.Name()); removeErr != nil {
			return errors.Join(err, removeErr)
		}
		if mkdirErr := os.Mkdir(w.Name(), 0700); mkdirErr != nil {
			return errors.Join(err, mkdirErr)
		}
		if childErr := os.WriteFile(filepath.Join(w.Name(), "retained"), []byte("partial"), 0600); childErr != nil {
			return errors.Join(err, childErr)
		}
	}
	if w.closeError {
		err = errors.Join(err, errInjectedClose)
	}
	return err
}

func injectWriter(b *DiskOverflowBuffer, configure func(*faultWriter)) {
	b.openWriter = func(name string) (bufferWriter, error) {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		w := &faultWriter{File: f}
		configure(w)
		return w, nil
	}
}

func TestWriteFaultSuccessfulCleanupNeverAdmitsAndReusesSequence(t *testing.T) {
	for _, kind := range []string{"partial_data", "short_prefix", "short_data", "close_error"} {
		t.Run(kind, func(t *testing.T) {
			b, err := New(Config{Dir: t.TempDir()})
			require.NoError(t, err)
			injectWriter(b, func(w *faultWriter) {
				switch kind {
				case "partial_data":
					w.failAt = 2
				case "short_prefix":
					w.failAt = 1
					w.short = true
				case "short_data":
					w.failAt = 2
					w.short = true
				case "close_error":
					w.closeError = true
				}
			})
			err = b.Write(products(5))
			require.ErrorIs(t, err, ErrDiskWrite)
			switch kind {
			case "partial_data":
				require.ErrorIs(t, err, errInjectedWrite)
			case "short_prefix", "short_data":
				require.ErrorIs(t, err, io.ErrShortWrite)
			case "close_error":
				require.ErrorIs(t, err, errInjectedClose)
			}
			require.Empty(t, b.admitted)
			require.Empty(t, b.accounted)
			require.Zero(t, b.writeSequence)
			require.Zero(t, b.GetMetrics().CurrentBytes)
			require.Zero(t, b.GetMetrics().TotalWrites)
			_, err = os.Stat(b.filename(0))
			require.True(t, os.IsNotExist(err))
			b.openWriter = openBufferWriter
			require.NoError(t, b.Write(products(3)))
			require.EqualValues(t, 1, b.writeSequence)
			batch, outcome, err := b.ReadWithOutcome()
			require.NoError(t, err)
			require.Len(t, batch.Packets, 3)
			require.Equal(t, Settlement{}, outcome)
			outcome, err = b.CloseWithOutcome()
			require.NoError(t, err)
			require.Equal(t, Settlement{}, outcome)
		})
	}
}

func TestWriteFaultFailedCleanupLatchesWithoutAdmittingOrRecounting(t *testing.T) {
	for _, kind := range []string{"partial_data", "short_data", "close_error"} {
		t.Run(kind, func(t *testing.T) {
			b, err := New(Config{Dir: t.TempDir()})
			require.NoError(t, err)
			injectWriter(b, func(w *faultWriter) {
				w.blockRemove = true
				if kind == "close_error" {
					w.closeError = true
				} else {
					w.failAt = 2
					w.short = kind == "short_data"
				}
			})
			require.ErrorIs(t, b.Write(products(7)), ErrDiskWrite)
			require.Empty(t, b.admitted)
			require.Len(t, b.accounted, 1)
			require.NotNil(t, b.writeFault)
			metrics := b.GetMetrics()
			require.Zero(t, metrics.PendingBatches)
			require.Zero(t, metrics.TotalWrites)
			require.Positive(t, metrics.CurrentBytes)
			b.openWriter = func(string) (bufferWriter, error) { t.Fatal("latched writer opened another file"); return nil, nil }
			latchedErr := b.Write(products(9))
			require.ErrorIs(t, latchedErr, b.writeFault)
			require.NotErrorIs(t, latchedErr, ErrDiskWrite)
			require.Equal(t, metrics, b.GetMetrics())
			batch, outcome, err := b.ReadWithOutcome()
			require.NoError(t, err)
			require.Nil(t, batch)
			require.Equal(t, Settlement{}, outcome)
			outcome, err = b.CloseWithOutcome()
			require.Error(t, err)
			require.Equal(t, Settlement{}, outcome)
			outcome, err = b.CloseWithOutcome()
			require.Error(t, err)
			require.Equal(t, Settlement{}, outcome)
		})
	}
}

func TestBestEffortSyncWarningKeepsAdmittedBatch(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	injectWriter(b, func(w *faultWriter) { w.syncError = true })
	require.NoError(t, b.Write(products(2)))
	batch, outcome, err := b.ReadWithOutcome()
	require.NoError(t, err)
	require.Len(t, batch.Packets, 2)
	require.Zero(t, outcome)
	require.NoError(t, b.Close())
}
