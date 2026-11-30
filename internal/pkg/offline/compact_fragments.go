package offline

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

var errCompactContributorProvenance = errors.New("inconsistent compact fragment contributor provenance")

func (r *compactRow) validateContributorProvenance() error {
	if r.Contributors != nil && (!r.Derived || r.ViewRecipe != nil || *r.Contributors == (Locator{})) {
		return errCompactContributorProvenance
	}
	return nil
}

// Validate the mutually exclusive representations even for partial-column
// scans that omit the recipe and only materialize export data or a summary.
var (
	compactContributorsColumn = compactRowColumn("Contributors")
	compactDerivedColumn      = compactRowColumn("Derived")
	compactRecipeColumn       = compactRowColumn("ViewRecipe")
)

func compactRowColumn(name string) int {
	return 2 + slices.Index(compactFieldNames[reflect.TypeOf(compactRow{})], name)
}

func validateCompactContributorColumns(block []byte, count uint64) error {
	field := func(row uint64, col int) []byte {
		return compactBlockField(block, row, col, compactRowWires[col], compactRowWidths[col])
	}
	for row := uint64(0); row < count; row++ {
		group := field(row, compactContributorsColumn)
		if len(group) == 1 && group[0] == 0 {
			continue
		}
		if len(group) != 49 || group[0] != 1 || binary.LittleEndian.Uint32(group[1:]) == 0 ||
			field(row, compactDerivedColumn)[0] != 1 {
			return errCompactContributorProvenance
		}
		recipe := field(row, compactRecipeColumn)
		if len(recipe) != 1 || recipe[0] != 0 {
			return errCompactContributorProvenance
		}
	}
	return nil
}

func (c *compactState) validateContributorBacking(loc Locator, argument uint32) error {
	desc, err := c.registry.Describe(loc.BackingID)
	if err != nil {
		return err
	}
	if desc.Kind != BackingKindDerived || desc.Source.SourceIndex != int(argument) ||
		loc.Offset < 0 || loc.Length == 0 || loc.Offset > desc.Size || int64(loc.Length) > desc.Size-loc.Offset {
		return fmt.Errorf("invalid compact fragment contributor reference: %w", ErrInvalidLocator)
	}
	return nil
}

func (c *compactState) validateCompletingFragment(ctx context.Context, p PacketProvenance, argument uint32) error {
	if err := c.validateContributorBacking(p.Contributors, argument); err != nil {
		return err
	}
	var last FragmentContributor
	err := WalkFragmentContributors(ctx, c.registry, p.Contributors, func(member FragmentContributor) error {
		last = member
		return nil
	})
	if err != nil {
		return err
	}
	if last.PhysicalOrdinal != p.PhysicalOrdinal || last.Context != p.Context ||
		last.LinkType != p.OriginalLinkType || last.Capture.CaptureLength != p.OriginalCapture.CaptureLength ||
		last.Capture.Length != p.OriginalCapture.Length {
		return fmt.Errorf("fragment group completing record does not match compact row: %w", errCompactContributorProvenance)
	}
	return nil
}

func (c *compactState) visitContributors(ctx context.Context, id PacketID, argument uint32, loc Locator, visit func(RawRecord) error) error {
	if err := c.validateContributorBacking(loc, argument); err != nil {
		return err
	}
	return WalkFragmentContributors(ctx, c.registry, loc, func(member FragmentContributor) error {
		if member.Context.TimestampMissing {
			return fmt.Errorf("cannot export offline packet %d: fragment %d has no capture timestamp", id, member.PhysicalOrdinal)
		}
		lease, err := c.registry.Read(ctx, member.Locator)
		if err != nil {
			return fmt.Errorf("read offline packet %d fragment %d: %w", id, member.PhysicalOrdinal, err)
		}
		ci := member.Capture
		err = visit(RawRecord{
			ID: id, Timestamp: ci.Timestamp, LinkType: member.LinkType,
			CapturedLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), RawData: lease.Bytes,
		})
		return errors.Join(err, lease.Close())
	})
}
