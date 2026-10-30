package capture

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type refusingReassemblyFactory struct{ calls int }

func (f *refusingReassemblyFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, reassembly.AssemblerContext) reassembly.Stream {
	f.calls++
	return nil
}

func TestTCPAssemblerPreservesFactoryAdmissionRefusal(t *testing.T) {
	delegate := &refusingReassemblyFactory{}
	wrapper := observedStreamFactory{factory: delegate}
	if stream := wrapper.New(limitTestNetFlow, gopacket.Flow{}, nil, nil); stream != nil {
		t.Fatal("observer wrapped an admission refusal as a non-nil stream")
	}
	assembler := NewTCPAssembler(delegate)
	for range 3 {
		tcp := &layers.TCP{SrcPort: 50567, DstPort: 80, SYN: true, Seq: 1}
		tcp.SetInternalPortsForTesting()
		assembler.Assemble(limitTestNetFlow, tcp, time.Unix(100, 0))
	}
	if closed := assembler.FlushAll(); closed != 0 {
		t.Fatalf("observer retained %d refused connections", closed)
	}
	if delegate.calls != 4 {
		t.Fatalf("factory calls = %d, want direct observer plus three independent attempts", delegate.calls)
	}
}
