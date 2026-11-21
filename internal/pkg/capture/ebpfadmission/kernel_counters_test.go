//go:build linux

package ebpfadmission

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
)

func TestKernelCounterObjects(t *testing.T) {
	for _, order := range []struct {
		file  string
		order binary.ByteOrder
	}{{"admission_bpfel.o", binary.LittleEndian}, {"admission_bpfeb.o", binary.BigEndian}} {
		t.Run(order.file, func(t *testing.T) {
			spec, err := ebpf.LoadCollectionSpec(order.file)
			require.NoError(t, err)
			require.Equal(t, order.order, spec.ByteOrder)
			counter := spec.Maps["counters"]
			require.Equal(t, ebpf.PerCPUArray, counter.Type)
			require.Equal(t, uint32(16), counter.ValueSize)
			value, ok := counter.Value.(*btf.Struct)
			require.True(t, ok)
			require.Equal(t, uint32(16), value.Size)
			require.Len(t, value.Members, 2)
			require.Equal(t, "value", value.Members[0].Name)
			require.Equal(t, btf.Bits(0), value.Members[0].Offset)
			require.Equal(t, "overflow", value.Members[1].Name)
			require.Equal(t, btf.Bits(64), value.Members[1].Offset)
			instructions, err := Translate(rawFilter(t, "udp port 53"))
			require.NoError(t, err)
			var encoded bytes.Buffer
			require.NoError(t, instructions.Marshal(&encoded, order.order), "translated rejection counter must encode in either byte order")
			for _, atomicCounters := range []bool{false, true} {
				program := spec.Copy().Programs["admit"]
				require.NoError(t, configureCounterUpdate(program, atomicCounters))
				prefix, err := translateCounters(rawFilter(t, "udp port 53"), 0, atomicCounters)
				require.NoError(t, err)
				prefix[0].Metadata = program.Instructions[0].Metadata
				program.Instructions[0].Metadata = asm.Metadata{}
				program.Instructions = append(prefix, program.Instructions...)
				encoded.Reset()
				require.NoError(t, program.Instructions.Marshal(&encoded, order.order), "generated helper and translated caller must link in either mode")
			}
		})
	}
}

func TestKernelCounterCellSums(t *testing.T) {
	for _, test := range []struct {
		name      string
		cells     []mediaadmission.KernelCounterCell
		cpus      int
		want      uint64
		saturated bool
		invalid   bool
	}{
		{name: "zero", cells: []mediaadmission.KernelCounterCell{{}, {}}, cpus: 2},
		{name: "exact max", cells: []mediaadmission.KernelCounterCell{{Value: math.MaxUint64 - 1}, {Value: 1}}, cpus: 2, want: math.MaxUint64},
		{name: "sum overflow", cells: []mediaadmission.KernelCounterCell{{Value: math.MaxUint64}, {Value: 1}}, cpus: 2, want: math.MaxUint64, saturated: true},
		{name: "cell overflow", cells: []mediaadmission.KernelCounterCell{{Value: math.MaxUint64, Overflow: 1}}, cpus: 1, want: math.MaxUint64, saturated: true},
		{name: "bad flag", cells: []mediaadmission.KernelCounterCell{{Value: math.MaxUint64, Overflow: 2}}, cpus: 1, invalid: true},
		{name: "bad value", cells: []mediaadmission.KernelCounterCell{{Value: 1, Overflow: 1}}, cpus: 1, invalid: true},
		{name: "empty layout", invalid: true},
		{name: "changed layout", cells: []mediaadmission.KernelCounterCell{{}}, cpus: 2, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := append([]mediaadmission.KernelCounterCell(nil), test.cells...)
			got, saturated, err := sumKernelCounterCells(test.cells, test.cpus)
			if test.invalid {
				require.Error(t, err)
				require.Zero(t, got)
				require.False(t, saturated)
			} else {
				require.NoError(t, err)
				require.Equal(t, test.want, got)
				require.Equal(t, test.saturated, saturated)
			}
			require.Equal(t, before, test.cells, "snapshot arithmetic must not mutate raw cells")
		})
	}
}

func kernelCounterBackend(t *testing.T) *Backend {
	t.Helper()
	if os.Getenv("LIPPYCAT_EBPF_TEST") != "1" {
		t.Skip("not exercised: requires privileged isolated Linux BPF; set LIPPYCAT_EBPF_TEST=1")
	}
	b, err := NewBackend(Options{EndpointCapacity: 8, SelectorCapacity: 8, Domains: 2, EvidenceBytes: 4096, ShadowSampleEvery: 1})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	return b
}

func seedKernelCounter(t *testing.T, b *Backend, reason uint32, cells []mediaadmission.KernelCounterCell) {
	t.Helper()
	require.Len(t, cells, b.possibleCPUs)
	require.NoError(t, b.maps["counters"].Update(reason, cells, ebpf.UpdateExist))
}

func readKernelCounter(t *testing.T, b *Backend, reason uint32) []mediaadmission.KernelCounterCell {
	t.Helper()
	var cells []mediaadmission.KernelCounterCell
	require.NoError(t, b.maps["counters"].Lookup(reason, &cells))
	require.Len(t, cells, b.possibleCPUs)
	return cells
}

// These tests execute the actual C counter helper and the injected classic-BPF
// rejection path. Program.Test is kernel program execution, not NIC traffic.
func TestKernelCounterProgramBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		reason uint32
		filter string
		legacy bool
	}{
		{"C admission", 0, "", false}, {"translated predicate", 12, "udp port 53", false},
		{"legacy C admission", 0, "", true}, {"legacy translated predicate", 12, "udp port 53", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := kernelCounterBackend(t)
			if test.legacy {
				// Exercise the compatibility object on this kernel without claiming
				// old-kernel or RT execution. No concurrent update is induced here.
				b.atomicCounters = false
			}
			var filter []bpf.RawInstruction
			if test.filter != "" {
				filter = rawFilter(t, test.filter)
			}
			program, err := b.NewProgram(0, 65535, 1, filter)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, program.Close()) })
			packet := testRunFrame(fixture(t, "192.0.2.1", "192.0.2.2", 4000, 5000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}))
			run := func() {
				t.Helper()
				got, _, err := program.Test(packet)
				require.NoError(t, err)
				require.Zero(t, got, "arithmetic must not change rejection decisions")
			}
			cells := make([]mediaadmission.KernelCounterCell, b.possibleCPUs)
			for i := range cells {
				cells[i].Value = math.MaxUint64 - 1
			}
			seedKernelCounter(t, b, test.reason, cells)
			run()
			advanced := false
			for _, cell := range readKernelCounter(t, b, test.reason) {
				require.Zero(t, cell.Overflow, "reaching exact Max is not overflow")
				require.Contains(t, []uint64{math.MaxUint64 - 1, math.MaxUint64}, cell.Value)
				advanced = advanced || cell.Value == math.MaxUint64
			}
			require.True(t, advanced)
			for i := range cells {
				cells[i].Value = math.MaxUint64
			}
			seedKernelCounter(t, b, test.reason, cells)
			run()
			overflowed := false
			for _, cell := range readKernelCounter(t, b, test.reason) {
				require.Equal(t, uint64(math.MaxUint64), cell.Value)
				require.LessOrEqual(t, cell.Overflow, uint64(1))
				overflowed = overflowed || cell.Overflow == 1
			}
			require.True(t, overflowed)
			before := readKernelCounter(t, b, test.reason)
			run()
			for i, cell := range readKernelCounter(t, b, test.reason) {
				require.Equal(t, uint64(math.MaxUint64), cell.Value)
				require.GreaterOrEqual(t, cell.Overflow, before[i].Overflow, "overflow is sticky")
			}
			snapshot, err := b.KernelCounters(0)
			require.NoError(t, err)
			require.True(t, snapshot.CountersSaturated)
			require.False(t, snapshot.EvidenceLostSaturated, "other reasons cannot mark reason11")
		})
	}
}

func TestKernelCounterSnapshots(t *testing.T) {
	b := kernelCounterBackend(t)
	initial, err := b.KernelCounters(0)
	require.NoError(t, err)
	require.NotEmpty(t, initial.CounterEpoch)
	require.Equal(t, [16]uint64{}, initial.Counters)
	require.False(t, initial.CountersSaturated)
	require.Len(t, initial.EvidenceLost, b.possibleCPUs)
	require.NoError(t, b.SetControl(context.Background(), 0, mediaadmission.Control{Mode: mediaadmission.KernelShadow, Generation: 2}))
	reader, err := b.DecisionReader()
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	afterControl, err := b.KernelCounters(1)
	require.NoError(t, err)
	require.Equal(t, initial.CounterEpoch, afterControl.CounterEpoch)
	require.NotEqual(t, initial.CounterEpoch, kernelCounterBackend(t).counterEpoch)

	if b.possibleCPUs >= 2 {
		cells := make([]mediaadmission.KernelCounterCell, b.possibleCPUs)
		cells[0].Value, cells[1].Value = math.MaxUint64, 1
		seedKernelCounter(t, b, 11, cells)
		first, err := b.KernelCounters(0)
		require.NoError(t, err)
		require.Equal(t, uint64(math.MaxUint64), first.Counters[11])
		require.True(t, first.CountersSaturated)
		require.True(t, first.EvidenceLostSaturated)
		require.Zero(t, first.EvidenceLost[0].Overflow, "sum saturation is not a cell overflow")
		cells[1].Value++
		seedKernelCounter(t, b, 11, cells)
		second, err := b.KernelCounters(0)
		require.NoError(t, err)
		require.Equal(t, first.Counters, second.Counters)
		require.NotEqual(t, first.EvidenceLost, second.EvidenceLost, "later loss remains observable after sum cap")
		second.EvidenceLost[0].Value = 0
		third, err := b.KernelCounters(0)
		require.NoError(t, err)
		require.Equal(t, uint64(math.MaxUint64), third.EvidenceLost[0].Value)
	}
	for _, bad := range []mediaadmission.KernelCounterCell{{Value: math.MaxUint64, Overflow: 2}, {Value: 1, Overflow: 1}} {
		cells := make([]mediaadmission.KernelCounterCell, b.possibleCPUs)
		cells[0] = bad
		seedKernelCounter(t, b, 15, cells)
		got, err := b.KernelCounters(0)
		require.Error(t, err)
		require.Equal(t, mediaadmission.KernelCounterSnapshot{}, got, "failed reads cannot qualify partial counts")
	}
	got, err := b.KernelCounters(2)
	require.Error(t, err)
	require.Equal(t, mediaadmission.KernelCounterSnapshot{}, got)
	require.NoError(t, b.Close())
	got, err = b.KernelCounters(0)
	require.ErrorIs(t, err, mediaadmission.ErrClosed)
	require.Equal(t, mediaadmission.KernelCounterSnapshot{}, got)
}

func TestKernelCounterEvidenceLossAfterSumCap(t *testing.T) {
	b := kernelCounterBackend(t)
	program, err := b.NewProgram(0, 65535, 1, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, program.Close()) })
	require.NoError(t, b.SetControl(context.Background(), 0, mediaadmission.Control{Mode: mediaadmission.KernelShadow, Generation: 1}))
	packet := testRunFrame(fixture(t, "192.0.2.1", "192.0.2.2", 4000, 5000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}))
	run := func() {
		t.Helper()
		got, _, err := program.Test(packet)
		require.NoError(t, err)
		require.Equal(t, uint32(65535), got, "evidence loss cannot change shadow capture acceptance")
	}
	// No reader drains this bounded ring. Exercise actual reservation failures
	// before seeding the diagnostic boundary; no loss event is manufactured.
	for range 128 {
		run()
	}
	full, err := b.KernelCounters(0)
	require.NoError(t, err)
	require.Positive(t, full.Counters[11])
	cells := make([]mediaadmission.KernelCounterCell, b.possibleCPUs)
	cells[0].Value = math.MaxUint64
	if len(cells) > 1 {
		cells[1].Value = 1
	}
	seedKernelCounter(t, b, 11, cells)
	before, err := b.KernelCounters(0)
	require.NoError(t, err)
	run()
	after, err := b.KernelCounters(0)
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), after.Counters[11])
	require.Equal(t, before.Counters[11], after.Counters[11])
	require.NotEqual(t, before.EvidenceLost, after.EvidenceLost, "raw CPU cells expose later actual loss after capped total")
	require.True(t, after.EvidenceLostSaturated)
	for i := range after.Counters {
		if i != 11 {
			require.GreaterOrEqual(t, after.Counters[i], before.Counters[i])
		}
	}
}
