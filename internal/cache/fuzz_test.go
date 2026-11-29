package cache

import (
	"testing"

	"github.com/miekg/dns"
)

// A cache key must be injective: two different questions must never share one
// entry, or a client could receive another name's answer. The key is built by
// concatenation with "|" separators, and "|" is legal inside a DNS label, so
// injectivity is not obvious by inspection.
//
// It holds because the name is always the prefix and the remaining fields are
// appended in a fixed order, so a name containing the separator only ever makes
// the key longer — it cannot shift the suffix to match a shorter key. This fuzz
// checks that rather than trusting the argument.
func FuzzKeyIsInjective(f *testing.F) {
	f.Add("a", uint16(dns.TypeA), uint16(dns.ClassINET), false, false, uint64(0))
	f.Add("a|1|1|00|0", uint16(dns.TypeA), uint16(dns.ClassINET), false, false, uint64(0))
	f.Add("A.Test.", uint16(dns.TypeAAAA), uint16(dns.ClassINET), true, false, uint64(7))

	f.Fuzz(func(t *testing.T, name1 string, qt1, qc1 uint16, do1, cd1 bool, gen1 uint64) {
		// Build a second question that differs in exactly one field and require
		// the key to differ. A collision here would be a cache poisoning vector.
		base := Key(name1, qt1, qc1, do1, cd1, gen1)
		type variant struct {
			name string
			key  string
		}
		variants := []variant{
			{"qtype+1", Key(name1, qt1+1, qc1, do1, cd1, gen1)},
			{"qclass+1", Key(name1, qt1, qc1+1, do1, cd1, gen1)},
			{"do flipped", Key(name1, qt1, qc1, !do1, cd1, gen1)},
			{"cd flipped", Key(name1, qt1, qc1, do1, !cd1, gen1)},
			{"generation+1", Key(name1, qt1, qc1, do1, cd1, gen1+1)},
			{"name+separator suffix", Key("x|"+name1, qt1, qc1, do1, cd1, gen1)},
			{"name+dot", Key(name1+".", qt1, qc1, do1, cd1, gen1)},
		}
		for _, v := range variants {
			if v.key == base {
				t.Fatalf("%s collided with the base key %q for name %q", v.name, base, name1)
			}
		}
		// Case must NOT distinguish: DNS names are case-insensitive, and two
		// spellings of one name sharing an entry is correct.
		if upper := Key(toUpperASCII(name1), qt1, qc1, do1, cd1, gen1); upper != base {
			t.Fatalf("case changed the key: %q vs %q for name %q", upper, base, name1)
		}
	})
}

func toUpperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}
