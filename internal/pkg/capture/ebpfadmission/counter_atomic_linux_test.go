//go:build linux

package ebpfadmission

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestCounterAtomicWireEncoding(t *testing.T) {
	for _, operation := range []asm.AtomicOp{asm.CmpXchg, asm.Xchg} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			var encoded bytes.Buffer
			instruction := counterAtomicInstruction(operation, 8)
			_, err := instruction.Marshal(&encoded, order)
			require.NoError(t, err)
			require.Equal(t, uint32(operation>>8), order.Uint32(encoded.Bytes()[4:8]), "actual BPF immediate selects atomic operation")
			var decoded asm.Instruction
			err = decoded.Unmarshal(bytes.NewReader(encoded.Bytes()), order, "")
			require.NoError(t, err)
			require.Equal(t, operation, decoded.OpCode.AtomicOp())
		}
	}
}

func TestCounterAtomicCompatibilitySelection(t *testing.T) {
	unsupported := &ebpf.VerifierError{Cause: unix.EINVAL, Log: []string{"BPF_STX uses reserved fields"}}
	for _, release := range []string{"5.8.0", "5.9.16-rt20", "5.10.240-rt", "5.11.22-vendor"} {
		modern, err := selectAtomicCounters(release, unsupported)
		require.NoError(t, err, release)
		require.False(t, modern)
	}
	for _, release := range []string{"", "5.7.99", "5.12.0", "6.18.0", "5.10", "5.10.vendor", "unknown"} {
		_, err := selectAtomicCounters(release, unsupported)
		require.Error(t, err, release)
	}
	for _, failure := range []error{unix.EPERM, unix.ENOMEM, unix.E2BIG, unix.EINVAL,
		&ebpf.VerifierError{Cause: unix.EPERM, Log: unsupported.Log},
		&ebpf.VerifierError{Cause: unix.EINVAL, Log: []string{"invalid stack access"}},
	} {
		_, err := selectAtomicCounters("5.10.1", failure)
		require.Error(t, err)
		require.True(t, errors.Is(err, failure))
	}
	modern, err := selectAtomicCounters("unknown", nil)
	require.NoError(t, err)
	require.True(t, modern, "capability success is authoritative independently of release")
}

func TestCounterAtomicHelperReplacement(t *testing.T) {
	old := asm.Mov.Imm(asm.R0, 0).WithSymbol("increment_counter")
	old = btf.WithFuncMetadata(old, &btf.Func{Name: "increment_counter"})
	next := btf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 42).WithSymbol("next"), &btf.Func{Name: "next"})
	program := &ebpf.ProgramSpec{Instructions: asm.Instructions{asm.Call.Label("increment_counter"), asm.Return(), old, asm.Return(), next, asm.Return()}}
	original := append(asm.Instructions(nil), program.Instructions...)
	require.NoError(t, configureCounterUpdate(program, false))
	require.Equal(t, original, program.Instructions)
	require.NoError(t, configureCounterUpdate(program, true))
	require.Equal(t, original[:2], program.Instructions[:2])
	require.Equal(t, "increment_counter", program.Instructions[2].Symbol())
	require.Equal(t, btf.FuncMetadata(&old), btf.FuncMetadata(&program.Instructions[2]))
	require.Equal(t, original[4:], program.Instructions[len(program.Instructions)-2:])
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		var encoded bytes.Buffer
		require.NoError(t, program.Instructions.Marshal(&encoded, order))
	}
	require.Error(t, configureCounterUpdate(nil, true))
	require.Error(t, configureCounterUpdate(&ebpf.ProgramSpec{}, true))
}

// Execute the actual generated helper, with an adversarial writer immediately
// before value CAS. This deterministically forces all eight failed exchanges.
func runCounterAtomicHelper(t *testing.T, value, marker uint64, contend bool) (uint64, uint64, int) {
	t.Helper()
	instructions := atomicCounterInstructions()
	labels, err := instructions.SymbolOffsets()
	require.NoError(t, err)
	var regs [11]uint64
	attempts := 0
	for pc, steps := 0, 0; ; pc, steps = pc+1, steps+1 {
		require.Less(t, steps, 200)
		ins := instructions[pc]
		switch ins.OpCode {
		case asm.LoadMem(asm.R0, asm.R1, 0, asm.DWord).OpCode:
			regs[ins.Dst] = value
		case asm.Mov.Reg(asm.R0, asm.R1).OpCode:
			regs[ins.Dst] = regs[ins.Src]
		case asm.Mov.Imm(asm.R0, 0).OpCode:
			regs[ins.Dst] = uint64(ins.Constant)
		case asm.Add.Imm(asm.R0, 0).OpCode:
			regs[ins.Dst] += uint64(ins.Constant)
		case asm.JEq.Imm(asm.R0, 0, "").OpCode:
			if regs[ins.Dst] == uint64(ins.Constant) {
				pc = labels[ins.Reference()] - 1
			}
		case asm.JEq.Reg(asm.R0, asm.R1, "").OpCode:
			if regs[ins.Dst] == regs[ins.Src] {
				pc = labels[ins.Reference()] - 1
			}
		case asm.Ja.Label("").OpCode:
			pc = labels[ins.Reference()] - 1
		case asm.CmpXchg.Mem(asm.R1, asm.R2, asm.DWord, 0).OpCode:
			cell := &marker
			if ins.Offset == 0 {
				cell = &value
				attempts++
				if contend {
					value++
				}
			}
			old := *cell
			if old == regs[asm.R0] {
				*cell = regs[ins.Src]
			}
			regs[asm.R0] = old
		case asm.Xchg.Mem(asm.R1, asm.R2, asm.DWord, 8).OpCode:
			marker, regs[ins.Src] = regs[ins.Src], marker
		case asm.Return().OpCode:
			return value, marker, attempts
		default:
			t.Fatalf("unhandled helper instruction: %v", ins)
		}
	}
}

func TestCounterAtomicGeneratedObjects(t *testing.T) {
	for _, path := range []string{"admission_bpfel.o", "admission_bpfeb.o"} {
		spec, err := ebpf.LoadCollectionSpec(path)
		require.NoError(t, err)
		program := spec.Programs["admit"]
		require.NotNil(t, program)
		require.NoError(t, configureCounterUpdate(program, true), path)
		var encoded bytes.Buffer
		require.NoError(t, program.Instructions.Marshal(&encoded, spec.ByteOrder), path)
		found := false
		for _, ins := range program.Instructions {
			if ins.OpCode == asm.CmpXchg.Mem(asm.R1, asm.R2, asm.DWord, 0).OpCode {
				found = true
			}
		}
		require.True(t, found)
	}
}

func TestCounterAtomicHelperBoundariesAndContention(t *testing.T) {
	for _, test := range []struct{ value, marker, wantValue, wantMarker uint64 }{
		{0, 0, 1, 0}, {math.MaxUint64 - 1, 0, math.MaxUint64, 0},
		{math.MaxUint64, 0, math.MaxUint64, 1}, {math.MaxUint64, 1, math.MaxUint64, 1},
		{math.MaxUint64, 2, math.MaxUint64, 2}, {5, 2, 6, 2},
	} {
		value, marker, _ := runCounterAtomicHelper(t, test.value, test.marker, false)
		require.Equal(t, test.wantValue, value)
		require.Equal(t, test.wantMarker, marker)
	}
	value, marker, attempts := runCounterAtomicHelper(t, 0, 0, true)
	require.Equal(t, 8, attempts)
	require.Equal(t, uint64(8), value, "only adversarial writer increments survive")
	require.Equal(t, uint64(2), marker, "incomplete diagnostic is permanently distinguishable from overflow")
	value, marker, _ = runCounterAtomicHelper(t, value, marker, false)
	require.Equal(t, uint64(9), value)
	require.Equal(t, uint64(2), marker)
}

func TestKernelCounterAtomicProbe(t *testing.T) {
	if os.Getenv("LIPPYCAT_EBPF_TEST") != "1" {
		t.Skip("requires privileged isolated Linux BPF; set LIPPYCAT_EBPF_TEST=1")
	}
	modern, err := detectAtomicCounters()
	require.NoError(t, err)
	if !modern {
		return // Historical compatibility selection does not claim modern execution.
	}
	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SocketFilter, License: "GPL", Instructions: asm.Instructions{
		asm.Mov.Imm(asm.R2, 7), asm.StoreMem(asm.RFP, -8, asm.R2, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -8),
		asm.Mov.Imm(asm.R0, 0), asm.Mov.Imm(asm.R2, 1),
		counterAtomicInstruction(asm.CmpXchg, 0),
		asm.LoadMem(asm.R0, asm.RFP, -8, asm.DWord), asm.Return(),
	}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, program.Close()) })
	value, _, err := program.Test(make([]byte, 64))
	require.NoError(t, err)
	require.Equal(t, uint32(7), value, "failed compare must leave memory unchanged; XADD would produce8")
}
