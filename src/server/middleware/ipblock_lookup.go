package middleware

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// IPBlockEntry is the runtime portion of a manually or automatically blocked CIDR.
type IPBlockEntry struct {
	CIDR      string
	ExpiresAt *time.Time
}

// IPBlockLookup is a concurrency-safe live matcher for persistent IP blocks.
type IPBlockLookup struct {
	mu    sync.RWMutex
	roots [2]*ipBlockTrieNode
}

type ipBlockTrieNode struct {
	children [2]*ipBlockTrieNode
	expires  *time.Time
	blocked  bool
}

// NewIPBlockLookup builds a matcher from persisted blocks.
func NewIPBlockLookup(entries []IPBlockEntry) (*IPBlockLookup, error) {
	lookup := &IPBlockLookup{}
	if err := lookup.Load(entries); err != nil {
		return nil, err
	}
	return lookup, nil
}

// Load atomically replaces the compiled prefix trie.
func (lookup *IPBlockLookup) Load(entries []IPBlockEntry) error {
	if lookup == nil {
		return errors.New("middleware: nil IP block lookup")
	}
	var roots [2]*ipBlockTrieNode
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err != nil {
			addr, addrErr := netip.ParseAddr(entry.CIDR)
			if addrErr != nil {
				return err
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefix = prefix.Masked()
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		if roots[family] == nil {
			roots[family] = &ipBlockTrieNode{}
		}
		node := roots[family]
		for bit := 0; bit < prefix.Bits(); bit++ {
			branch := addressBit(prefix.Addr(), bit)
			if node.children[branch] == nil {
				node.children[branch] = &ipBlockTrieNode{}
			}
			node = node.children[branch]
		}
		node.blocked = true
		if entry.ExpiresAt != nil {
			expires := entry.ExpiresAt.UTC()
			node.expires = &expires
		} else {
			node.expires = nil
		}
	}
	lookup.mu.Lock()
	lookup.roots = roots
	lookup.mu.Unlock()
	return nil
}

// Contains reports whether the address is covered by a permanent or active block.
func (lookup *IPBlockLookup) Contains(rawIP string) bool {
	if lookup == nil {
		return false
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	family := 1
	if addr.Is4() {
		family = 0
	}
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	node := lookup.roots[family]
	if node == nil {
		return false
	}
	now := time.Now().UTC()
	if node.blocked && (node.expires == nil || now.Before(*node.expires)) {
		return true
	}
	for bit := 0; bit < addr.BitLen(); bit++ {
		node = node.children[addressBit(addr, bit)]
		if node == nil {
			return false
		}
		if node.blocked && (node.expires == nil || now.Before(*node.expires)) {
			return true
		}
	}
	return false
}
