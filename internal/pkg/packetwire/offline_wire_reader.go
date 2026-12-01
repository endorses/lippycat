package packetwire

import (
	"errors"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
)

// RejectOfflineProvenanceBatchReader performs the preparatory profile fence
// before payload admission. It borrows a bounded stream and never allocates a
// packet, sidecar, or payload-sized workspace. Exactly length bytes are scanned.
func RejectOfflineProvenanceBatchReader(reader io.Reader, length int64) error {
	if reader == nil || length < 0 {
		return errors.New("invalid packet batch reader length")
	}
	input := &io.LimitedReader{R: reader, N: length}
	if err := rejectOfflineReader(input, true); err != nil {
		return err
	}
	if input.N != 0 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func readOfflineVarint(reader *io.LimitedReader) (uint64, error) {
	var result uint64
	var one [1]byte
	for i := 0; i < 10; i++ {
		if reader.N == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		if _, err := io.ReadFull(reader, one[:]); err != nil {
			return 0, err
		}
		b := one[0]
		if i == 9 && b > 1 {
			return 0, errors.New("invalid packet wire varint")
		}
		result |= uint64(b&127) << uint(i*7)
		if b < 128 {
			return result, nil
		}
	}
	return 0, errors.New("invalid packet wire varint")
}
func skipOfflineReader(reader *io.LimitedReader, n uint64) error {
	if n > uint64(reader.N) {
		return io.ErrUnexpectedEOF
	}
	var scratch [4096]byte
	for n > 0 {
		size := min(n, uint64(len(scratch)))
		if _, err := io.ReadFull(reader, scratch[:int(size)]); err != nil {
			return err
		}
		n -= size
	}
	return nil
}
func rejectOfflineReader(reader *io.LimitedReader, batch bool) error {
	for reader.N > 0 {
		tag, err := readOfflineVarint(reader)
		if err != nil {
			return err
		}
		number, kind := protowire.Number(tag>>3), protowire.Type(tag&7)
		if tag>>3 > uint64(protowire.MaxValidNumber) || number < 1 {
			return errors.New("invalid packet wire tag")
		}
		if !batch && number == OfflineProvenanceFieldNumber {
			return ErrOfflineProvenanceUnsupported
		}
		if !batch && number == OfflineFragmentOriginalsFieldNumber {
			return ErrFragmentOriginalsUnsupported
		}
		if !batch && number == LiveFragmentOriginalsFieldNumber {
			return ErrLiveFragmentOriginalsUnsupported
		}
		if !batch && number == OfflineTCPOriginalsFieldNumber {
			return ErrOfflineTCPOriginalsUnsupported
		}
		if !batch && number == LiveTCPOriginalsFieldNumber {
			return ErrLiveTCPOriginalsUnsupported
		}
		switch kind {
		case protowire.VarintType:
			if _, err := readOfflineVarint(reader); err != nil {
				return err
			}
		case protowire.Fixed32Type:
			if err := skipOfflineReader(reader, 4); err != nil {
				return err
			}
		case protowire.Fixed64Type:
			if err := skipOfflineReader(reader, 8); err != nil {
				return err
			}
		case protowire.BytesType:
			size, err := readOfflineVarint(reader)
			if err != nil {
				return err
			}
			if size > uint64(reader.N) {
				return io.ErrUnexpectedEOF
			}
			if batch && number == 4 {
				child := &io.LimitedReader{R: reader, N: int64(size)}
				if err := rejectOfflineReader(child, false); err != nil {
					return err
				}
			} else if err := skipOfflineReader(reader, size); err != nil {
				return err
			}
		default:
			// This profile never emits groups. Refuse malformed/legacy group-shaped
			// framing rather than recursively walking attacker-controlled nesting.
			return errors.New("unsupported packet wire group or type")
		}
	}
	return nil
}
