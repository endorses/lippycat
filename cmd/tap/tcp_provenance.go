//go:build tap || all

package tap

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
)

type tapAssemblyContext struct {
	info      gopacket.CaptureInfo
	namespace string
}

func (c tapAssemblyContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }
func (c tapAssemblyContext) ReassemblyNamespace() string          { return c.namespace }

func tapPacketContext(packet gopacket.Packet, source pipeline.SourceProvenance) (tapAssemblyContext, error) {
	info := packet.Metadata().CaptureInfo
	var namespace string
	if source.Kind == pipeline.SourcePCAPReplay {
		var err error
		scope := source.ObservationScope
		if scope.InputFile() == "" && source.InputFile != "" {
			facts := scope.Facts()
			facts.InputFile = source.InputFile
			scope, err = observationscope.New(facts)
			if err != nil {
				return tapAssemblyContext{}, fmt.Errorf("tap TCP physical file scope: %w", err)
			}
		}
		namespace, err = observationscope.FileStreamKey(scope)
		if err != nil {
			return tapAssemblyContext{}, fmt.Errorf("tap TCP physical file namespace: %w", err)
		}
		source.ObservationScope = scope
	} else {
		var err error
		namespace, err = capture.LiveStreamNamespace(packet, source.ObservationScope, source.InterfaceName)
		if err != nil {
			return tapAssemblyContext{}, fmt.Errorf("tap TCP physical live namespace: %w", err)
		}
	}
	info.AncillaryData = append(append([]any(nil), info.AncillaryData...), source)
	return tapAssemblyContext{info: info, namespace: namespace}, nil
}
