package cache

import (
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/miekg/dns"
)

type entry struct {
	msg       *dns.Msg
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
func Key(name string, qtype uint16) string {
	return strings.ToLower(name) + "|" + strconv.Itoa(int(qtype))
}
func (c *Cache) Get(key string) (*dns.Msg, bool) {
	if c.lru == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.lru.Get(key)
	if !ok {
		return nil, false
	}
	if time.Now().After(e.expiresAt) {
		c.lru.Remove(key)
		return nil, false
	}
	return e.msg.Copy(), true
}
func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration) {
	if c.lru == nil || msg == nil || ttl <= 0 {
		return
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl <= 0 {
		return
	}
	c.lru.Add(key, &entry{msg: msg.Copy(), expiresAt: time.Now().Add(ttl)})
}
func (c *Cache) Len() int {
	if c.lru == nil {
		return 0
	}
	return c.lru.Len()
}
