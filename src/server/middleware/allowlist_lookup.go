package middleware

import (
	"errors"
	"net/netip"
	"sync"

	"github.com/webappsgo/redxt/src/config"
)

// AllowlistLookup is a live, concurrency-safe IP allowlist.
type AllowlistLookup struct {
	mu      sync.RWMutex
	entries []config.AllowlistEntry
	roots   [2]*allowlistTrieNode
}

type allowlistTrieNode struct {
	children [2]*allowlistTrieNode
	entry    *config.AllowlistEntry
}

// NewAllowlistLookup builds a lookup from the configured entries.
func NewAllowlistLookup(entries []config.AllowlistEntry) (*AllowlistLookup, error) {
	lookup := &AllowlistLookup{}
	if err := lookup.Load(entries); err != nil {
		return nil, err
	}
	return lookup, nil
}

// Load atomically replaces the live entries and their compiled prefix trie.
func (lookup *AllowlistLookup) Load(entries []config.AllowlistEntry) error {
	if lookup == nil {
		return errors.New("middleware: nil allowlist lookup")
	}
	copyEntries := append([]config.AllowlistEntry(nil), entries...)
	var roots [2]*allowlistTrieNode
	for i := range copyEntries {
		cidr, err := config.NormalizeAllowlistCIDR(copyEntries[i].CIDR)
		if err != nil {
			return err
		}
		copyEntries[i].CIDR = cidr
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return err
		}
		prefix = prefix.Masked()
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		if roots[family] == nil {
			roots[family] = &allowlistTrieNode{}
		}
		node := roots[family]
		for bit := 0; bit < prefix.Bits(); bit++ {
			branch := addressBit(prefix.Addr(), bit)
			if node.children[branch] == nil {
				node.children[branch] = &allowlistTrieNode{}
			}
			node = node.children[branch]
		}
		node.entry = &copyEntries[i]
	}
	lookup.mu.Lock()
	lookup.entries = copyEntries
	lookup.roots = roots
	lookup.mu.Unlock()
	return nil
}

// Contains reports whether ip belongs to any configured allowlist entry.
func (lookup *AllowlistLookup) Contains(ip string) bool {
	return lookup.Match(ip) != nil
}

// Count reports the number of loaded entries.
func (lookup *AllowlistLookup) Count() int {
	if lookup == nil {
		return 0
	}
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	return len(lookup.entries)
}

// Match returns the most-specific entry containing ip, if any.
func (lookup *AllowlistLookup) Match(ip string) *config.AllowlistEntry {
	if lookup == nil {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return nil
	}
	addr = addr.Unmap()
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	family := 1
	if addr.Is4() {
		family = 0
	}
	node := lookup.roots[family]
	if node == nil {
		return nil
	}
	var best *config.AllowlistEntry
	if node.entry != nil {
		best = node.entry
	}
	for bit := 0; bit < addr.BitLen(); bit++ {
		node = node.children[addressBit(addr, bit)]
		if node == nil {
			break
		}
		if node.entry != nil {
			best = node.entry
		}
	}
	if best == nil {
		return nil
	}
	entry := *best
	return &entry
}
