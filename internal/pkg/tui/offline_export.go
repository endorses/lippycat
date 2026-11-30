//go:build tui || all

package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/tui/components"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// The worker starts immediately; a Bubble Tea command only delivers its result.
// Session cleanup can therefore cancel and join even an abandoned command.
type offlineExportState struct {
	cancel context.CancelFunc
	done   chan struct{}
	token  offline.Token
	result SaveCompleteMsg // published by closing done
}

type offlineExportCompleteMsg struct {
	session *offlineIndexedSession
	state   *offlineExportState
	token   offline.Token
}

func (m *Model) exportRunning() bool {
	if m.streamingSaves.retiring() {
		return true
	}
	if markedExportActive(m.markedExports.current()) {
		return true
	}
	if m.offlineExport == nil {
		return false
	}
	select {
	case <-m.offlineExport.done:
		return false
	default:
		return true
	}
}

func (m *Model) cancelOfflineExport() bool {
	cancelled := false
	if state := m.markedExports.current(); markedExportActive(state) {
		state.cancel()
		cancelled = true
	}
	if markedExportActive(m.offlineExport) {
		m.offlineExport.cancel()
		cancelled = true
	}
	return cancelled
}

func (m *Model) startOfflineExport(path string) tea.Cmd {
	if m.exportRunning() || m.uiState.SaveInProgress {
		return m.uiState.Toast.Show("A packet export is already in progress.", components.ToastInfo, components.ToastDurationNormal)
	}
	if m.offlineBrowse == nil {
		state, err := m.packetBrowserFor(m.offlineDataset())
		if err != nil {
			return m.markError(err)
		}
		m.offlineBrowse = state
	}
	b := m.offlineBrowse.owner
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return m.markError(fmt.Errorf("offline packet dataset is closing"))
	}
	if b.query == nil && !b.closed {
		q, err := offline.AllPackets(context.Background(), b.dataset, offline.Token{Dataset: b.dataset.Generation(), Revision: b.dataset.Revision(), Query: 1})
		if err != nil {
			b.mu.Unlock()
			return m.markError(err)
		}
		b.query = q
	}
	// Acquire ownership before returning to the event loop: a subsequent filter
	// replacement may close this query as soon as its result is published.
	pin, err := offline.PinQuery(b.query)
	b.mu.Unlock()
	if err != nil {
		return m.markError(err)
	}
	return m.startOfflinePinnedExport(path, pin, pin.IterateCaptureRecords, "Saving packets… Esc cancels export")
}

func (m *Model) startOfflinePinnedExport(path string, pin *offline.QueryPin, iterate offlineRawIterator, label string) tea.Cmd {
	owner, err := m.offlineTaskOwner()
	if err != nil {
		return m.markError(errors.Join(err, pin.Close()))
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &offlineExportState{cancel: cancel, done: make(chan struct{}), token: pin.Token()}
	owner.mu.Lock()
	if owner.closed {
		owner.mu.Unlock()
		cancel()
		return m.markError(errors.Join(errors.New("offline capture is closing"), pin.Close()))
	}
	m.offlineExport = s
	owner.export = s
	owner.mu.Unlock()
	session := m.offlineSession
	m.uiState.SaveInProgress = true
	go func() {
		defer close(s.done)
		defer cancel()
		count, err := exportOfflinePCAP(ctx, path, iterate)
		err = errors.Join(err, pin.Close())
		s.result = SaveCompleteMsg{Success: err == nil, Path: path, PacketsSaved: count, Error: err}
	}()
	return tea.Batch(m.uiState.Toast.ShowWithKey(label, components.ToastInfo, 0, components.ToastKeyFileSave), func() tea.Msg { <-s.done; return offlineExportCompleteMsg{session: session, state: s, token: s.token} })
}

type offlineRawIterator func(context.Context, func(offline.RawRecord) error) error

// Write beside the destination and publish only after every record and close
// succeeds. Cancellation, mixed links, corruption and disk errors never leave a
// successful-looking partial capture or replace an existing destination.
func exportOfflinePCAP(ctx context.Context, path string, iterate offlineRawIterator) (count uint64, err error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".lippycat-export-*.pcap")
	if err != nil {
		return 0, fmt.Errorf("create offline export: %w", err)
	}
	temp := f.Name()
	closed, published := false, false
	defer func() {
		if !closed {
			err = errors.Join(err, f.Close())
		}
		if !published {
			if removeErr := os.Remove(temp); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("remove incomplete export: %w", removeErr))
			}
		}
	}()
	count, err = writeOfflinePCAP(ctx, f, iterate)
	if err != nil {
		return count, err
	}
	if err = f.Sync(); err != nil {
		return count, fmt.Errorf("flush offline export: %w", err)
	}
	err = f.Close()
	closed = true
	if err != nil {
		return count, fmt.Errorf("close offline export: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return count, err
	}
	if err = os.Rename(temp, path); err != nil {
		return count, fmt.Errorf("publish offline export: %w", err)
	}
	published = true
	return count, nil
}

func writeOfflinePCAP(ctx context.Context, output io.Writer, iterate offlineRawIterator) (uint64, error) {
	w := pcapgo.NewWriterNanos(output)
	var count uint64
	var link layers.LinkType
	err := iterate(ctx, func(d offline.RawRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Classic PCAP stores unsigned 32-bit seconds. pcapgo silently wraps
		// out-of-range values and substitutes the current time for missing
		// timestamps, which PCAPNG simple packet blocks can legitimately carry.
		seconds := d.Timestamp.Unix()
		if d.Timestamp.IsZero() || seconds < 0 || seconds > math.MaxUint32 {
			return fmt.Errorf("cannot export offline packet %d: timestamp %s cannot be represented in PCAP (requires seconds from 0 through %d since Unix epoch)", d.ID, d.Timestamp, uint64(math.MaxUint32))
		}
		if count == 0 {
			link = d.LinkType
			if err := w.WriteFileHeader(math.MaxUint32, link); err != nil {
				return fmt.Errorf("write offline export header: %w", err)
			}
		} else if d.LinkType != link {
			return fmt.Errorf("cannot export mixed link types to PCAP (packet %d has %s; expected %s); export inputs separately", d.ID, d.LinkType, link)
		}
		if uint64(len(d.RawData)) != uint64(d.CapturedLength) || d.CapturedLength > d.OriginalLength {
			return fmt.Errorf("invalid capture lengths for offline packet %d", d.ID)
		}
		info := gopacket.CaptureInfo{Timestamp: d.Timestamp, CaptureLength: int(d.CapturedLength), Length: int(d.OriginalLength)}
		if err := w.WritePacket(info, d.RawData); err != nil {
			return fmt.Errorf("write offline packet %d: %w", d.ID, err)
		}
		count++
		return nil
	})
	if err == nil && count == 0 {
		err = fmt.Errorf("no packets to save")
	}
	return count, err
}
