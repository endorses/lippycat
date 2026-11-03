package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// RuntimeError identifies a post-readiness source failure. Diagnostics contain
// only the source and operation; Unwrap preserves the backend cause without
// disclosing backend text that may contain selectors or other captured values.
type RuntimeError struct {
	Source    string
	Operation string
	cause     error
}

func (e *RuntimeError) Error() string {
	return fmt.Sprintf("capture source %q %s failed", e.Source, e.Operation)
}
func (e *RuntimeError) Unwrap() error { return e.cause }
func newRuntimeError(source, operation string, cause error) *RuntimeError {
	return &RuntimeError{Source: source, Operation: operation, cause: cause}
}

type capturePacketReader interface {
	NextPacket() (gopacket.Packet, error)
}

// originalRecordReader counts source ownership before nextCapturePacket can
// discard a successful result because cancellation arrived during the read.
type originalRecordReader struct {
	reader   capturePacketReader
	observed func()
}

func (r originalRecordReader) NextPacket() (gopacket.Packet, error) {
	packet, err := r.reader.NextPacket()
	if err == nil && packet != nil {
		r.observed()
	}
	return packet, err
}

// Classification follows every cause: one permanent cause must not disappear
// merely because another joined cause is a timeout, cancellation, or EOF.
func allPacketReadCauses(err error, classify func(error) bool) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !allPacketReadCauses(cause, classify) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok && wrapped.Unwrap() != nil {
		return allPacketReadCauses(wrapped.Unwrap(), classify)
	}
	return classify(err)
}
func retryPacketReadCause(err error) bool {
	if errors.Is(err, pcap.NextErrorTimeoutExpired) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
		return true
	}
	transient, ok := err.(net.Error)
	return ok && (transient.Timeout() || transient.Temporary())
}
func retryPacketRead(err error) bool { return allPacketReadCauses(err, retryPacketReadCause) }
func cancellationPacketReadCause(err error) bool {
	return retryPacketReadCause(err) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
func cancellationPacketRead(err error) bool {
	return allPacketReadCauses(err, cancellationPacketReadCause)
}
func packetReadEOF(err error) bool {
	return allPacketReadCauses(err, func(cause error) bool { return errors.Is(cause, io.EOF) })
}

func offlineCaptureSource(iface interface{}) bool {
	source, ok := iface.(interface{ IsOffline() bool })
	return ok && source.IsOffline()
}

func nextCapturePacket(ctx context.Context, reader capturePacketReader, source string, offline bool) (gopacket.Packet, error) {
	for {
		if ctx.Err() != nil {
			return nil, nil
		}
		packet, err := reader.NextPacket()
		if err == nil && packet == nil {
			err = io.ErrNoProgress
		}
		if err == nil {
			if ctx.Err() != nil {
				return nil, nil
			}
			return packet, nil
		}
		if ctx.Err() != nil && cancellationPacketRead(err) {
			return nil, nil
		}
		if retryPacketRead(err) {
			continue
		}
		if packetReadEOF(err) && offline {
			return nil, nil
		}
		operation := "read"
		if packetReadEOF(err) {
			operation = "live reader termination"
		}
		return nil, newRuntimeError(source, operation, err)
	}
}
