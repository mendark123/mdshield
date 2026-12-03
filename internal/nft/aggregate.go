package nft

import (
	"math/bits"
	"net/netip"
	"sort"
)

// u128 is an address as a 128-bit number (IPv4 in the low 32 bits).
type u128 struct{ hi, lo uint64 }

func (a u128) cmp(b u128) int {
	switch {
	case a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo):
		return -1
	case a == b:
		return 0
	}
	return 1
}

func (a u128) add1() (u128, bool) {
	lo, c := bits.Add64(a.lo, 1, 0)
	hi, c2 := bits.Add64(a.hi, 0, c)
	return u128{hi, lo}, c2 != 0
}

// mask returns the number with the low n bits set.
func mask(n int) u128 {
	switch {
	case n <= 0:
		return u128{}
	case n < 64:
		return u128{0, 1<<uint(n) - 1}
	case n == 64:
		return u128{0, ^uint64(0)}
	case n < 128:
		return u128{1<<uint(n-64) - 1, ^uint64(0)}
	}
	return u128{^uint64(0), ^uint64(0)}
}

func (a u128) or(b u128) u128 { return u128{a.hi | b.hi, a.lo | b.lo} }

func (a u128) trailingZeros() int {
	if a.lo != 0 {
		return bits.TrailingZeros64(a.lo)
	}
	if a.hi != 0 {
		return 64 + bits.TrailingZeros64(a.hi)
	}
	return 128
}

func toU128(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{0, uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])}
	}
	b := a.As16()
	var hi, lo uint64
	for i := 0; i < 8; i++ {
		hi = hi<<8 | uint64(b[i])
		lo = lo<<8 | uint64(b[8+i])
	}
	return u128{hi, lo}
}

func fromU128(x u128, v4 bool) netip.Addr {
	if v4 {
		return netip.AddrFrom4([4]byte{byte(x.lo >> 24), byte(x.lo >> 16), byte(x.lo >> 8), byte(x.lo)})
	}
	var b [16]byte
	for i := 0; i < 8; i++ {
		b[7-i] = byte(x.hi >> (8 * i))
		b[15-i] = byte(x.lo >> (8 * i))
	}
	return netip.AddrFrom16(b)
}

type span struct{ from, to u128 }

// Aggregate returns the smallest list of prefixes covering exactly the same
// addresses: duplicates and prefixes inside larger ones are dropped, and
// overlapping or adjacent ones are joined (two neighbouring /25 become a
// /24). Large blocklists shrink, and nft loads them faster.
func Aggregate(ps []netip.Prefix) []netip.Prefix {
	var v4, v6 []span
	for _, p := range ps {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
		}
		width := 128
		if p.Addr().Is4() {
			width = 32
		}
		from := toU128(p.Addr())
		s := span{from, from.or(mask(width - p.Bits()))}
		if width == 32 {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	out := make([]netip.Prefix, 0, len(ps))
	out = appendSpans(out, merge(v4), true)
	return appendSpans(out, merge(v6), false)
}

func merge(ss []span) []span {
	if len(ss) == 0 {
		return nil
	}
	sort.Slice(ss, func(i, j int) bool { return ss[i].from.cmp(ss[j].from) < 0 })
	out := ss[:1]
	for _, s := range ss[1:] {
		last := &out[len(out)-1]
		next, overflow := last.to.add1()
		if overflow || s.from.cmp(next) <= 0 { // overlapping or adjacent
			if s.to.cmp(last.to) > 0 {
				last.to = s.to
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// appendSpans writes each span as the fewest prefixes.
func appendSpans(out []netip.Prefix, ss []span, v4 bool) []netip.Prefix {
	width := 128
	if v4 {
		width = 32
	}
	for _, s := range ss {
		from := s.from
		for {
			// the largest block aligned at from that ends within the span
			n := min(from.trailingZeros(), width)
			for n > 0 && from.or(mask(n)).cmp(s.to) > 0 {
				n--
			}
			out = append(out, netip.PrefixFrom(fromU128(from, v4), width-n))
			end := from.or(mask(n))
			if end.cmp(s.to) >= 0 {
				break
			}
			from, _ = end.add1()
		}
	}
	return out
}
