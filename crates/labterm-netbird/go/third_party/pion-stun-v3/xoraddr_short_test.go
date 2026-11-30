// Labterm backport: regression test for GHSA-34rh-wp3j-6cxc.

package stun

import (
	"errors"
	"io"
	"testing"
)

// A peer or STUN server can send an XOR-MAPPED-ADDRESS shorter than its
// family field; decoding it must fail, not panic.
func TestXORMappedAddressShortValue(t *testing.T) {
	for _, value := range [][]byte{{}, {0x00}, {0x00, 0x01}, {0x00, 0x01, 0x00, 0x00}} {
		built := New()
		built.Add(AttrXORMappedAddress, value)
		built.WriteHeader()
		// Decode from an exact-size buffer, as off the wire, so reading
		// past the value hits the end of the slice.
		raw := make([]byte, len(built.Raw))
		copy(raw, built.Raw)
		m := &Message{Raw: raw}
		if err := m.Decode(); err != nil {
			t.Fatalf("value %x: decode: %v", value, err)
		}
		var addr XORMappedAddress
		if err := addr.GetFrom(m); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("value %x: got %v, want io.ErrUnexpectedEOF", value, err)
		}
	}
}
