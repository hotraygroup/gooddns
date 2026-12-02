package cache

import (
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/miekg/dns"
)

// uncompressedLen returns the message size without name compression. Msg.Len
// reports the compressed size when msg.Compress is set, which would let a large
// answer slip past the cache size bound. The shallow copy only changes the flag
// for the measurement; Set still stores a deep copy.
func uncompressedLen(msg *dns.Msg) int {
	if !msg.Compress {
		return msg.Len()
	}
	clone := *msg
	clone.Compress = false
	return clone.Len()
}

// maxMessageLen bounds one cached answer. Without it a hostile zone can make
// each of the cache-size entries hold tens of kilobytes of A records, turning
// the entry-count-bounded cache into a remote memory exhaustion vector. Large
// answers are still served, just not cached.
const maxMessageLen = 8 << 10

type entry struct {
	msg       *dns.Msg
	storedAt  time.Time
	expiresAt time.Time
}
type Cache struct {
	lru    *lru.Cache[string, *entry]
	maxTTL time.Duration
	mu     sync.Mutex
}

func New(size int, maxTTL time.Duration) *Cache {
	c := &Cache{maxTTL: maxTTL}
	if size > 0 {
		cache, err := lru.New[string, *entry](size)
		if err == nil {
			c.lru = cache
		}
	}
	return c
}

// Key identifies a cached answer. The DO and CD bits are part of the key
// because both change what a validating upstream is allowed to return: DO asks
// for RRSIGs, and CD asks the upstream to hand back data it could not validate.
func Key(name string, qtype, qclass uint16, do, cd bool, generation uint64) string {
	return strings.ToLower(name) + "|" +
		strconv.Itoa(int(qtype)) + "|" +
		strconv.Itoa(int(qclass)) + "|" +
		boolDigit(do) + boolDigit(cd) + "|" +
		strconv.FormatUint(generation, 10)
}

func boolDigit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
func (c *Cache) Get(key string) (*dns.Msg, bool) {
	if c.lru == nil {
		return nil, false
	}
	c.mu.Lock()
	e, ok := c.lru.Get(key)
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	now := time.Now()
	remaining := e.expiresAt.Sub(now)
	if remaining <= 0 {
		// Remove the entry we actually inspected, not whatever is under the
		// key now: another goroutine may have Set a fresh entry between the
		// Get and this line, and removing that one would turn a live entry
		// into a spurious miss.
		if current, found := c.lru.Peek(key); found && current == e {
			c.lru.Remove(key)
		}
		c.mu.Unlock()
		return nil, false
	}
	c.mu.Unlock()
	// Entries are immutable after Set, so the copy and TTL walk can happen
	// without holding the cache lock.
	msg := e.msg.Copy()
	ageTTLs(msg, now.Sub(e.storedAt), remaining)
	return msg, true
}

// ageTTLs reduces every record's TTL by the time the entry spent in the cache
// and caps it at the entry's remaining lifetime, which already includes
// cache-max-ttl. OPT records carry flags in their TTL field, so they are left
// untouched.
func ageTTLs(msg *dns.Msg, elapsed, remaining time.Duration) {
	// RR TTLs are uint32 seconds; clamp so a very large cache-max-ttl cannot
	// wrap the conversion.
	maxTTLSec := int64(remaining / time.Second)
	if maxTTLSec > math.MaxUint32 {
		maxTTLSec = math.MaxUint32
	}
	maxTTL := uint32(maxTTLSec)
	elapsedSec := uint32(elapsed / time.Second)
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := rr.Header().Ttl
			if elapsedSec >= ttl {
				ttl = 0
			} else {
				ttl -= elapsedSec
			}
			if ttl > maxTTL {
				ttl = maxTTL
			}
			rr.Header().Ttl = ttl
		}
	}
}

func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration) {
	if c.lru == nil || msg == nil || ttl <= 0 || msg.Truncated {
		return
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl <= 0 || uncompressedLen(msg) > maxMessageLen {
		return
	}
	now := time.Now()
	// Take the same lock Get uses for its expiry removal: without it a Set
	// landing between Get's Peek and Remove would install a fresh entry that
	// the removal then deletes.
	c.mu.Lock()
	c.lru.Add(key, &entry{msg: msg.Copy(), storedAt: now, expiresAt: now.Add(ttl)})
	c.mu.Unlock()
}
func (c *Cache) Len() int {
	if c.lru == nil {
		return 0
	}
	return c.lru.Len()
}

// Enabled reports whether the cache is configured with both positive capacity
// and positive maximum TTL.
func (c *Cache) Enabled() bool {
	return c != nil && c.lru != nil && c.maxTTL > 0
}

// MaxTTL returns the configured maximum TTL, or 0 if c is nil.
func (c *Cache) MaxTTL() time.Duration {
	if c == nil {
		return 0
	}
	return c.maxTTL
}
