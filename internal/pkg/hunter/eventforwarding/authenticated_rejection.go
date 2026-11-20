package eventforwarding

import (
	"errors"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AuthenticatedRejectionReason recognizes an authorization rejection returned by
// the same event stream whose logical destination, TLS chain and pinned SPKI
// this client verified. It does not authenticate arbitrary status errors or
// establish that a caller's connection generation is still current.
func AuthenticatedRejectionReason(err error) (destinationaccess.Reason, bool) {
	var rejection *authenticatedRejectionError
	if !errors.As(err, &rejection) {
		return "", false
	}
	return rejection.reason, true
}

type authenticatedRejectionError struct {
	reason destinationaccess.Reason
	err    error
}

func (e *authenticatedRejectionError) Error() string { return e.err.Error() }
func (e *authenticatedRejectionError) Unwrap() error { return e.err }

// authenticatedRejectionStream is constructed only after response verification.
// Wrapping stream methods, rather than Serve's final error, prevents callbacks,
// storage and independent RPCs from borrowing this stream's authentication.
type authenticatedRejectionStream struct{ Stream }

func (s authenticatedRejectionStream) Send(message *eventsv1.EventIngressMessage) error {
	return authenticatedStreamError(s.Stream.Send(message))
}

func (s authenticatedRejectionStream) Recv() (*eventsv1.EventIngressControl, error) {
	control, err := s.Stream.Recv()
	return control, authenticatedStreamError(err)
}

func authenticatedStreamError(err error) error {
	var reason destinationaccess.Reason
	switch status.Code(err) {
	case codes.Unauthenticated:
		reason = destinationaccess.ReasonAuthenticationRejected
	case codes.PermissionDenied:
		reason = destinationaccess.ReasonPermissionDenied
	default:
		return err
	}
	return &authenticatedRejectionError{reason: reason, err: err}
}
