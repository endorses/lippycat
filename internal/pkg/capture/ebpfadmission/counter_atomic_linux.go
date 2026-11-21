//go:build linux

package ebpfadmission

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// Probe the actual operation and program type, rather than ISA v3 (which only
// establishes JMP32 support). No map or packet side effects are involved.
func detectAtomicCounters() (bool, error) {
	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "counter_cas", Type: ebpf.SocketFilter, License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R2, 0), asm.StoreMem(asm.RFP, -8, asm.R2, asm.DWord),
			asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -8),
			asm.Mov.Imm(asm.R0, 0), asm.Mov.Imm(asm.R2, 1),
			counterAtomicInstruction(asm.CmpXchg, 0),
			asm.Mov.Imm(asm.R0, 0), asm.Return(),
		},
	})
	if err == nil {
		if closeErr := program.Close(); closeErr != nil {
			return false, fmt.Errorf("close counter atomic probe: %w", closeErr)
		}
		return true, nil
	}
	var uts unix.Utsname
	if unameErr := unix.Uname(&uts); unameErr != nil {
		return false, fmt.Errorf("identify counter compatibility kernel: %w", unameErr)
	}
	release := unix.ByteSliceToString(uts.Release[:])
	return selectAtomicCounters(release, err)
}

// The legacy helper is limited to released 5.8--5.11 execution semantics:
// AF_PACKET filters run in BH-disabled contexts; mainline prevents preemption,
// and the official RT trees serialize BH sections using per-CPU local locks.
// Later RT kernels can allow concurrent same-CPU BH execution. A generic load
// failure, a version string alone, or absent realtime sysfs never permits fallback.
func selectAtomicCounters(release string, probeErr error) (bool, error) {
	if probeErr == nil {
		return true, nil
	}
	parts := strings.SplitN(release, ".", 3)
	old := false
	if len(parts) == 3 {
		major, majorErr := strconv.Atoi(parts[0])
		minor, minorErr := strconv.Atoi(parts[1])
		// Require a numeric patch component, permitting normal release suffixes.
		patch := strings.FieldsFunc(parts[2], func(r rune) bool { return r < '0' || r > '9' })
		old = majorErr == nil && minorErr == nil && major == 5 && minor >= 8 && minor <= 11 && len(patch) != 0 && parts[2][0] >= '0' && parts[2][0] <= '9'
	}
	var verifier *ebpf.VerifierError
	unsupported := false
	if errors.Is(probeErr, unix.EINVAL) && errors.As(probeErr, &verifier) {
		for _, line := range verifier.Log {
			if strings.TrimSpace(line) == "BPF_STX uses reserved fields" || strings.TrimSpace(line) == "BPF_XADD uses reserved fields" {
				unsupported = true
			}
		}
	}
	if old && unsupported {
		return false, nil
	}
	return false, fmt.Errorf("probe socket-filter atomic counters on %s: %w", release, probeErr)
}

// Replace only the linked noinline helper. The generated legacy object contains
// no modern atomics and can still be loaded on the explicitly supported old ISA.
func configureCounterUpdate(program *ebpf.ProgramSpec, atomic bool) error {
	if !atomic {
		return nil
	}
	if program == nil {
		return errors.New("configure counter update: nil program")
	}
	start, end := -1, len(program.Instructions)
	for i := range program.Instructions {
		ins := &program.Instructions[i]
		if start < 0 && ins.Symbol() == "increment_counter" {
			start = i
			continue
		}
		if start >= 0 && btf.FuncMetadata(ins) != nil {
			end = i
			break
		}
	}
	if start < 0 {
		return errors.New("configure counter update: increment_counter function missing")
	}
	replacement := atomicCounterInstructions()
	replacement[0] = replacement[0].WithMetadata(program.Instructions[start].Metadata)
	updated := make(asm.Instructions, 0, len(program.Instructions)-(end-start)+len(replacement))
	updated = append(updated, program.Instructions[:start]...)
	updated = append(updated, replacement...)
	updated = append(updated, program.Instructions[end:]...)
	program.Instructions = updated
	return nil
}

func atomicCounterInstructions() asm.Instructions {
	instructions := make(asm.Instructions, 0, 80)
	for attempt := 0; attempt < 8; attempt++ {
		instructions = append(instructions,
			asm.LoadMem(asm.R0, asm.R1, 0, asm.DWord),
			asm.JEq.Imm(asm.R0, -1, "counter_numeric_overflow"),
			asm.Mov.Reg(asm.R3, asm.R0),
			asm.Mov.Reg(asm.R2, asm.R0), asm.Add.Imm(asm.R2, 1),
			counterAtomicInstruction(asm.CmpXchg, 0),
			asm.JEq.Reg(asm.R0, asm.R3, "counter_return"),
		)
	}
	// Exhausted contention is not numeric overflow. Persist an invalid marker;
	// neither later successful updates nor overflow may turn it back into 0/1.
	instructions = append(instructions,
		asm.Mov.Imm(asm.R2, 2), counterAtomicInstruction(asm.Xchg, 8),
		asm.Ja.Label("counter_return"),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("counter_numeric_overflow"),
		asm.Mov.Imm(asm.R2, 1), counterAtomicInstruction(asm.CmpXchg, 8),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("counter_return"), asm.Return(),
	)
	return instructions
}

// cilium/ebpf v0.22.0 Marshal derives its encoded immediate before it expands
// AtomicOp from OpCode. Set both representations so the wire operation remains
// CMPXCHG/XCHG instead of accidentally becoming legacy XADD (immediate zero).
func counterAtomicInstruction(operation asm.AtomicOp, offset int16) asm.Instruction {
	instruction := operation.Mem(asm.R1, asm.R2, asm.DWord, offset)
	instruction.Constant = int64(operation >> 8)
	return instruction
}
