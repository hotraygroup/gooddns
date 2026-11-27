package chnroute

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"go4.org/netipx"
)

// ParseAPNIC parses CN IPv4 ranges from APNIC delegated statistics.
func ParseAPNIC(r io.Reader) (*Set, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var b netipx.IPSetBuilder
	countRows := 0
	for line := 1; sc.Scan(); line++ {
		p := strings.Split(sc.Text(), "|")
		if len(p) < 7 {
			// A truncated CN IPv4 row means the dump is damaged; silently
			// skipping it would under-report China and misroute traffic.
			if len(p) >= 3 && p[0] == "apnic" && p[1] == "CN" && p[2] == "ipv4" {
				return nil, fmt.Errorf("line %d: truncated CN IPv4 record", line)
			}
			continue
		}
		if p[0] != "apnic" || p[1] != "CN" || p[2] != "ipv4" {
			continue
		}
		if p[6] != "allocated" && p[6] != "assigned" {
			continue
		}
		start, err := netip.ParseAddr(p[3])
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid start address: %w", line, err)
		}
		n, err := strconv.Atoi(p[4])
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("line %d: invalid count %q", line, p[4])
		}
		if !start.Is4() {
			return nil, fmt.Errorf("line %d: expected IPv4 address", line)
		}
		start4 := start.As4()
		startInt := uint64(binary.BigEndian.Uint32(start4[:]))
		offset := uint64(n - 1)
		if offset > uint64(math.MaxUint32)-startInt {
			return nil, fmt.Errorf("line %d: IPv4 range overflows", line)
		}
		var last4 [4]byte
		binary.BigEndian.PutUint32(last4[:], uint32(startInt+offset))
		last := netip.AddrFrom4(last4)
		if !last.Is4() {
			return nil, fmt.Errorf("line %d: invalid IPv4 range end", line)
		}
		b.AddRange(netipx.IPRangeFrom(start, last))
		countRows++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if countRows == 0 {
		return nil, fmt.Errorf("no CN IPv4 records found")
	}
	s, _ := b.IPSet()
	return &Set{s: s}, nil
}
