package capture

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// Strict startup must never call a generic network opener, even if it plans
// to reject the handle or replace its filter immediately afterwards.
func openCaptureSource(source pcaptypes.PcapInterface, predicate *bpfutil.Predicate, installer FilterInstaller) error {
	if predicate == nil || installer != nil && len(predicate.All) == 0 && len(predicate.Any) == 0 {
		return source.SetHandle()
	}
	if network, ok := source.(interface{ SetKernelHandle() error }); ok {
		if _, exact := installer.(KernelFilterInstaller); installer != nil && !exact {
			return ErrKernelPolicyInstallerConflict
		}
		return network.SetKernelHandle()
	}
	if file, ok := source.(interface{ SetCaptureFileHandle() error }); ok {
		return file.SetCaptureFileHandle()
	}
	if handle, err := source.Handle(); err == nil && handle != nil && handle.IsOffline() {
		return nil
	}
	return pcap.ErrKernelCaptureUnsupported
}

// All sockets have their final program installed before any receives.
type kernelActivation struct{ handle *pcap.Handle }

func (k kernelActivation) Activate() error { return k.handle.StartKernelCapture() }
func (kernelActivation) Close() error      { return nil }

func prepareExactFilter(ctx context.Context, handle *pcap.Handle, name, expression string, installer FilterInstaller, options *CaptureOptions) (PreparedFilter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if installer != nil && len(options.LivePredicate.All) == 0 && len(options.LivePredicate.Any) == 0 {
		return prepareCaptureFilter(ctx, handle, name, "", installer, nil)
	}
	if handle.IsOffline() {
		matcher, err := options.LivePredicate.CompileOffline(handle.LinkType(), handle.SnapLen())
		if err != nil {
			return nil, err
		}
		options.filePredicate = matcher
		// Fixture installers coordinate startup and resource lifetimes. The
		// independent file matchers still check every frame before decoding.
		if installer != nil {
			return prepareCaptureFilter(ctx, handle, name, expression, installer, nil)
		}
		return nil, nil
	}
	exact, ok := installer.(KernelFilterInstaller)
	if installer != nil && !ok {
		return nil, ErrKernelPolicyInstallerConflict
	}
	if !handle.IsKernelCapture() {
		return nil, errors.New("capture source does not provide receive-disabled kernel filtering")
	}
	program, err := compileWirePredicate(handle, options.LivePredicate)
	if err != nil {
		return nil, err
	}
	if exact != nil {
		if err := exact.InstallKernelFilter(ctx, handle, name, program); err != nil {
			return nil, err
		}
	} else if err := handle.SetKernelBPFInstructionFilter(program); err != nil {
		return nil, errors.New("kernel rejected capture filter")
	}
	return kernelActivation{handle}, nil
}

func compileWirePredicate(handle *pcap.Handle, predicate *bpfutil.Predicate) ([]pcap.BPFInstruction, error) {
	program, err := predicate.CompileLive(handle.CompileBPFFilter)
	if err != nil {
		return nil, err
	}
	return bpfutil.ForRawEthernetKernel(program)
}

type filteredFileSource struct {
	ctx       context.Context
	source    gopacket.PacketDataSource
	predicate *bpfutil.OfflinePredicate
}

func (f filteredFileSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	for {
		if err := f.ctx.Err(); err != nil {
			return nil, gopacket.CaptureInfo{}, err
		}
		data, info, err := f.source.ReadPacketData()
		if err != nil || f.predicate.Matches(info, data) {
			return data, info, err
		}
	}
}
