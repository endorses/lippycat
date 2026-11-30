// Package streamregistration implements the registration handshake shared by
// packet and event RPCs. Each product has its own generation and metadata keys.
package streamregistration

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const Version = 1
const GenerationSize = 32

type Product string

const (
	Event  Product = "event"
	Packet Product = "packet"
)

func (p Product) generationKey() string { return "lippycat-" + string(p) + "-stream-generation-bin" }

func (p Product) confirmationKey() string { return "lippycat-" + string(p) + "-stream-registration" }

func (p Product) Negotiate(offered uint32, selected bool) (uint32, []byte, error) {
	if offered != 0 && offered != Version {
		return 0, nil, status.Errorf(codes.InvalidArgument, "unsupported %s stream registration version", p)
	}
	if offered == 0 || !selected {
		return 0, nil, nil
	}
	generation := make([]byte, GenerationSize)
	if _, err := rand.Read(generation); err != nil {
		return 0, nil, status.Errorf(codes.Internal, "generate %s stream registration identity", p)
	}
	return Version, generation, nil
}

func (p Product) ValidateSelection(version uint32, generation []byte, selected bool) error {
	if version == 0 && len(generation) == 0 || version == Version && selected && len(generation) == GenerationSize {
		return nil
	}
	return fmt.Errorf("invalid %s stream registration selection", p)
}

// WithGeneration replaces any inherited outgoing value, including when falling
// back to a legacy immediate hop. Other outgoing metadata remains available.
func (p Product) WithGeneration(ctx context.Context, generation []byte) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx)
	if md == nil {
		md = metadata.MD{}
	}
	if len(generation) == 0 {
		md.Delete(p.generationKey())
	} else {
		md.Set(p.generationKey(), string(generation))
	}
	return metadata.NewOutgoingContext(ctx, md)
}

func (p Product) Required(ctx context.Context) bool {
	md, _ := metadata.FromOutgoingContext(ctx)
	return len(md.Get(p.generationKey())) != 0
}

func (p Product) Presented(ctx context.Context) bool {
	return len(metadata.ValueFromIncomingContext(ctx, p.generationKey())) != 0
}

func (p Product) ValidateOpen(ctx context.Context, expected []byte) error {
	values := metadata.ValueFromIncomingContext(ctx, p.generationKey())
	if len(values) == 0 && len(expected) == 0 {
		return nil
	}
	if len(values) != 1 || len(values[0]) != GenerationSize || subtle.ConstantTimeCompare([]byte(values[0]), expected) != 1 {
		return status.Errorf(codes.Aborted, "%s stream registration is no longer current", p)
	}
	return nil
}

func (p Product) Confirmation(ctx context.Context) metadata.MD {
	if !p.Presented(ctx) {
		return nil
	}
	return metadata.Pairs(p.confirmationKey(), "1")
}

func (p Product) VerifyConfirmation(ctx context.Context, headers metadata.MD) error {
	if !p.Required(ctx) {
		return nil
	}
	values := headers.Get(p.confirmationKey())
	if len(values) != 1 || values[0] != "1" {
		return fmt.Errorf("%s stream registration confirmation missing or unsupported", p)
	}
	return nil
}

// VerifyStream reads the confirmation from the same RPC that returned the
// readiness control. A legacy peer need not provide response headers.
func (p Product) VerifyStream(ctx context.Context, stream interface{ Header() (metadata.MD, error) }) error {
	if !p.Required(ctx) {
		return nil
	}
	headers, err := stream.Header()
	if err != nil {
		return err
	}
	return p.VerifyConfirmation(ctx, headers)
}
