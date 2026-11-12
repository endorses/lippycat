package capture

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
)

// ValidateOfflineSourceFilters opens and closes each source's initial capture
// header and compiles the expression using the same framing and native DLT
// conversion as execution. It never calls Next, emits packets or activates a
// producer. Later PCAPNG interfaces/sections and packet framing are still checked
// by the runtime reader; this is not validation of the complete file.
func ValidateOfflineSourceFilters(ctx context.Context, paths []string, expression string, options CaptureOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var limitsErr error
	ctx, limitsErr = withOfflineReaderOptions(ctx, options)
	if limitsErr != nil {
		return limitsErr
	}
	if len(paths) == 0 || uint64(len(paths)) > uint64(offlineFileLimitFromContext(ctx)) {
		return errors.New("invalid offline capture source count")
	}
	options = options.Clone()
	// Detached candidate inspection must not report a source runtime failure.
	ctx = context.WithValue(ctx, offlineRuntimeErrorKey{}, func(error) {})
	if options.FilterInstaller != nil || options.Promiscuous != nil || options.Snaplen != 0 || options.ReassembleIPFragmentsWhen != nil {
		return errors.New("offline filter validation does not support live capture options")
	}
	if options.IPv4Defrag != (IPv4DefragConfig{}) {
		ctx = WithIPv4DefragConfig(ctx, options.IPv4Defrag)
	}
	if options.IPv6Defrag != (IPv6DefragConfig{}) {
		ctx = WithIPv6DefragConfig(ctx, options.IPv6Defrag)
	}
	if options.ESPConfig != nil {
		ctx = WithOfflineESPConfig(ctx, *options.ESPConfig)
	}
	for i, path := range paths {
		if path == "" {
			return errors.New("offline source path is empty")
		}
		cursor, err := newOfflineCursor(ctx, pcaptypes.CreateOfflinePathInterface(path), "", uint32(i))
		if err == nil {
			if expression != "" {
				var link layers.LinkType
				link, err = offlineBPFLinkType(cursor.linkType)
				if err == nil {
					err = bpfutil.ValidateExpression(expression, []layers.LinkType{link})
				}
			}
			err = errors.Join(err, cursor.inputGuard.Validate(), closeOfflineCursor(cursor))
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// The cursor receives no expression; shared validation scrubs compiler errors.
			return fmt.Errorf("validate offline capture header or filter: %w", err)
		}
	}
	return nil
}
