package offline

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// FragmentContributor identifies a physical source record used to build an
// indexed datagram. Capture holds the timestamp, lengths and interface only.
type FragmentContributor struct {
	Locator         Locator
	Capture         gopacket.CaptureInfo
	LinkType        layers.LinkType
	PhysicalOrdinal uint64
	Context         CaptureContext
}

// Pages are private to an open dataset. Every page and source record has a
// hashed locator in the session backing registry. Pages are appended from last
// to first so a strictly decreasing offset suffices to detect cycles.
const contributorMagic = "LCFC\x01"
const contributorHeaderBytes = len(contributorMagic) + 48

type fragmentRecord struct {
	Locator    Locator
	Ordinal    uint64
	Seconds    int64
	Nanos      uint32
	WireLength uint32
	Context    CaptureContext
}

var contributorRecordBytes = binary.Size(fragmentRecord{})

func (f FragmentContributor) record() (fragmentRecord, error) {
	ci := f.Capture
	if ci.CaptureLength < 0 || uint64(ci.CaptureLength) != uint64(f.Locator.Length) || ci.Length < ci.CaptureLength || uint64(ci.Length) > math.MaxUint32 ||
		ci.InterfaceIndex < 0 || uint64(ci.InterfaceIndex) != uint64(f.Context.InterfaceID) || uint32(f.LinkType) != f.Context.LinkType {
		return fragmentRecord{}, errors.New("invalid physical fragment capture facts")
	}
	return fragmentRecord{f.Locator, f.PhysicalOrdinal, ci.Timestamp.Unix(), uint32(ci.Timestamp.Nanosecond()), uint32(ci.Length), f.Context}, nil
}

func (r fragmentRecord) validate(reg *BackingRegistry, sourceIndex int) error {
	c := r.Context
	if r.Nanos >= 1e9 || r.WireLength < r.Locator.Length || uint64(r.WireLength) > math.MaxInt || uint64(c.InterfaceID) > math.MaxInt ||
		c.LinkType > math.MaxUint16 || (c.Format != CaptureFormatPCAP && c.Format != CaptureFormatPCAPNG) ||
		(c.ByteOrder != CaptureLittleEndian && c.ByteOrder != CaptureBigEndian) ||
		!((c.TimestampResolutionBase == 10 && c.TimestampResolutionExponent <= 19) || (c.TimestampResolutionBase == 2 && c.TimestampResolutionExponent <= 63)) {
		return errors.New("invalid physical fragment metadata")
	}
	backing, err := reg.Describe(r.Locator.BackingID)
	if err != nil {
		return err
	}
	if backing.Kind == BackingKindDerived || backing.Source.SourceIndex != sourceIndex || r.Locator.Offset < 0 || r.Locator.Offset > backing.Size || int64(r.Locator.Length) > backing.Size-r.Locator.Offset {
		return fmt.Errorf("invalid physical fragment source: %w", ErrInvalidLocator)
	}
	return nil
}

// Reassembly is scoped to one physical interface in one file section. A
// timestamp can be absent on individual records in that same scope.
func (r fragmentRecord) follows(previous fragmentRecord) error {
	currentContext, priorContext := r.Context, previous.Context
	currentContext.TimestampMissing = false
	priorContext.TimestampMissing = false
	if currentContext != priorContext || r.Locator.BackingID != previous.Locator.BackingID {
		return errors.New("fragment contributors cross a physical capture scope")
	}
	if r.Ordinal <= previous.Ordinal || r.Locator.Offset < previous.Locator.Offset || r.Locator.Offset-previous.Locator.Offset < int64(previous.Locator.Length) {
		return errors.New("fragment contributors out of physical order")
	}
	return nil
}

func (r fragmentRecord) contributor() FragmentContributor {
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(r.Seconds, int64(r.Nanos)).UTC(), CaptureLength: int(r.Locator.Length), Length: int(r.WireLength), InterfaceIndex: int(r.Context.InterfaceID)}
	return FragmentContributor{r.Locator, ci, layers.LinkType(r.Context.LinkType), r.Ordinal, r.Context}
}

// StoreFragmentContributors writes only the locators and capture facts. Source
// bytes remain in their original backing. The shared cache and scratch budgets
// bound the encoding buffer and all pages, including partially written groups.
func StoreFragmentContributors(ctx context.Context, reg *BackingRegistry, sourceIndex int, records []FragmentContributor) (Locator, error) {
	if len(records) == 0 {
		return Locator{}, errors.New("empty fragment contributor group")
	}
	// Bound temporary workspace even when the configured record limit is large.
	pageBytes := int(min(reg.storage.limits.MaxRecordBytes, 64<<10))
	perPage := (pageBytes - contributorHeaderBytes) / contributorRecordBytes
	if perPage < 1 {
		return Locator{}, errors.New("offline record limit cannot hold a physical fragment descriptor")
	}
	pageBytes = contributorHeaderBytes + min(perPage, len(records))*contributorRecordBytes
	if err := reg.storage.reserveMemory(ctx, uint64(pageBytes)); err != nil {
		return Locator{}, err
	}
	defer reg.storage.releaseMemory(uint64(pageBytes))
	buf := make([]byte, pageBytes)
	copy(buf, contributorMagic)
	var next Locator
	for end := len(records); end > 0; {
		begin := max(0, end-perPage)
		at := contributorHeaderBytes
		if _, err := binary.Encode(buf[len(contributorMagic):at], binary.LittleEndian, next); err != nil {
			return Locator{}, err
		}
		var previous fragmentRecord
		if begin > 0 {
			var err error
			previous, err = records[begin-1].record()
			if err != nil {
				return Locator{}, err
			}
		}
		for i := begin; i < end; i++ {
			record, err := records[i].record()
			if err != nil {
				return Locator{}, err
			}
			if err := record.validate(reg, sourceIndex); err != nil {
				return Locator{}, err
			}
			if i > 0 {
				if err := record.follows(previous); err != nil {
					return Locator{}, err
				}
			}
			previous = record
			n, err := binary.Encode(buf[at:], binary.LittleEndian, record)
			if err != nil {
				return Locator{}, err
			}
			at += n
		}
		var err error
		next, err = reg.AppendDerived(ctx, sourceIndex, buf[:at])
		if err != nil {
			return Locator{}, err
		}
		end = begin
	}
	return next, nil
}

// WalkFragmentContributors visits physical records in capture order and holds
// only one page lease at a time. The visitor can read the referenced source
// bytes using the registry's checked Read operation.
func WalkFragmentContributors(ctx context.Context, reg *BackingRegistry, first Locator, visit func(FragmentContributor) error) error {
	backing, err := reg.Describe(first.BackingID)
	if err != nil {
		return err
	}
	if backing.Kind != BackingKindDerived {
		return ErrInvalidLocator
	}
	var previous fragmentRecord
	for page := first; page != (Locator{}); {
		page, err = readContributorPage(ctx, reg, page, backing.Source.SourceIndex, &previous, visit)
		if err != nil {
			return err
		}
	}
	return nil
}

func readContributorPage(ctx context.Context, reg *BackingRegistry, page Locator, sourceIndex int, previous *fragmentRecord, visit func(FragmentContributor) error) (next Locator, err error) {
	lease, err := reg.Read(ctx, page)
	if err != nil {
		return Locator{}, err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	data := lease.Bytes
	if len(data) < contributorHeaderBytes+contributorRecordBytes || string(data[:len(contributorMagic)]) != contributorMagic || (len(data)-contributorHeaderBytes)%contributorRecordBytes != 0 {
		return Locator{}, errors.New("invalid fragment contributor page")
	}
	if _, err := binary.Decode(data[len(contributorMagic):contributorHeaderBytes], binary.LittleEndian, &next); err != nil {
		return Locator{}, err
	}
	if next != (Locator{}) && (next.BackingID != page.BackingID || next.Offset < 0 || next.Offset >= page.Offset || int64(next.Length) > page.Offset-next.Offset) {
		return Locator{}, ErrInvalidLocator
	}
	for at := contributorHeaderBytes; at < len(data); at += contributorRecordBytes {
		if err := ctx.Err(); err != nil {
			return Locator{}, err
		}
		var r fragmentRecord
		if _, err := binary.Decode(data[at:], binary.LittleEndian, &r); err != nil {
			return Locator{}, err
		}
		if err := r.validate(reg, sourceIndex); err != nil {
			return Locator{}, err
		}
		if previous.Locator.BackingID != 0 {
			if err := r.follows(*previous); err != nil {
				return Locator{}, err
			}
		}
		*previous = r
		if err := visit(r.contributor()); err != nil {
			return Locator{}, err
		}
	}
	return next, nil
}
