package nft

import (
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

func prefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Fields(s) {
		out = append(out, netip.MustParsePrefix(f))
	}
	return out
}

func joined(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, " ")
}

func TestAggregate(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0/25 10.0.0.128/25":                    "10.0.0.0/24",
		"10.0.0.0/24 10.0.0.7/32 10.0.0.0/24":          "10.0.0.0/24",
		"10.0.0.1/32 10.0.0.2/32":                      "10.0.0.1/32 10.0.0.2/32",
		"10.0.0.1/32 10.0.0.2/32 10.0.0.3/32":          "10.0.0.1/32 10.0.0.2/31",
		"192.0.2.0/24 198.51.100.0/24":                 "192.0.2.0/24 198.51.100.0/24",
		"0.0.0.0/1 128.0.0.0/1":                        "0.0.0.0/0",
		"255.255.255.255/32 255.255.255.254/32":        "255.255.255.254/31",
		"2001:db8::/33 2001:db8:8000::/33 10.1.0.0/16": "10.1.0.0/16 2001:db8::/32",
		"2001:db8::1/128 2001:db8::/120":               "2001:db8::/120",
		"10.0.0.5/24":                                  "10.0.0.0/24",
	} {
		if got := joined(Aggregate(prefixes(in))); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

// The result must cover exactly the same addresses.
func TestAggregateSameCoverage(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var in []netip.Prefix
	for i := 0; i < 3000; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(r.Intn(4)), byte(r.Intn(256)), byte(r.Intn(256))})
		in = append(in, netip.PrefixFrom(a, 22+r.Intn(11)).Masked())
	}
	out := Aggregate(in)
	if len(out) >= len(in) {
		t.Fatalf("no reduction: %d -> %d", len(in), len(out))
	}
	covered := func(ps []netip.Prefix, a netip.Addr) bool {
		for _, p := range ps {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for i := 0; i < 20000; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(r.Intn(5)), byte(r.Intn(256)), byte(r.Intn(256))})
		if covered(in, a) != covered(out, a) {
			t.Fatalf("%s differs", a)
		}
	}
	// no two output prefixes overlap
	for i := 1; i < len(out); i++ {
		if out[i-1].Overlaps(out[i]) {
			t.Fatalf("overlap %s %s", out[i-1], out[i])
		}
	}
}

func BenchmarkAggregate(b *testing.B) {
	r := rand.New(rand.NewSource(1))
	in := make([]netip.Prefix, 300000)
	for i := range in {
		in[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(1 + r.Intn(222)), byte(r.Intn(256)), byte(r.Intn(256)), 0}), 24)
	}
	for i := 0; i < b.N; i++ {
		Aggregate(append([]netip.Prefix(nil), in...))
	}
}
