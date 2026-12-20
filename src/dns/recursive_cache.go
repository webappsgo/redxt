package dns

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	maxRecursiveCacheEntries        = 4096
	maxRecursiveBackgroundRefreshes = 64
	maxRecursiveStaleAge            = 24 * time.Hour
	recursiveStaleTTL               = 30
	recursiveStaleWait              = 1800 * time.Millisecond
	recursiveFailureRecheck         = 30 * time.Second
)

type recursiveCacheEntry struct {
	response *mdns.Msg
	inserted time.Time
	ttl      uint32
	version  uint64
}

type recursiveCacheOrderEntry struct {
	key     string
	version uint64
}

type recursiveResponseCache struct {
	mu                     sync.Mutex
	entries                map[string]recursiveCacheEntry
	order                  []recursiveCacheOrderEntry
	refreshing             map[string]struct{}
	failedAt               map[string]time.Time
	refreshSlots           chan struct{}
	now                    func() time.Time
	version                uint64
	invalidationGeneration uint64
}

func newRecursiveResponseCache() *recursiveResponseCache {
	return &recursiveResponseCache{entries: make(map[string]recursiveCacheEntry), refreshing: make(map[string]struct{}),
		failedAt: make(map[string]time.Time), refreshSlots: make(chan struct{}, maxRecursiveBackgroundRefreshes), now: time.Now}
}

func (c *recursiveResponseCache) resolve(ctx context.Context, request *mdns.Msg,
	resolver func(context.Context, *mdns.Msg) *mdns.Msg, cachePolicy ...func(*mdns.Msg) bool) *mdns.Msg {
	if resolver == nil {
		return nil
	}
	if request == nil || len(request.Question) != 1 {
		return resolver(ctx, request)
	}
	if len(cachePolicy) > 0 && cachePolicy[0] != nil && !cachePolicy[0](request) {
		return resolver(ctx, request)
	}
	generation := c.currentInvalidationGeneration()
	key, cacheable := recursiveCacheKey(request)
	if address := recursiveClientAddress(ctx); address.IsValid() {
		key += "|client:" + address.String()
	}
	if cacheable {
		if response := c.get(key, request); response != nil {
			return response
		}
		if request.RecursionDesired {
			if stale := c.getStale(key, request); stale != nil {
				if c.failureRecentlyRechecked(key) || !c.beginRefresh(key) {
					return stale
				}
				workerContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), iterativeResolutionTimeout)
				result := make(chan *mdns.Msg, 1)
				go func() {
					defer cancel()
					fresh := resolver(workerContext, request.Copy())
					c.rememberAtGeneration(generation, key, request, fresh)
					c.finishRefresh(key, request, fresh)
					result <- fresh
				}()
				timer := time.NewTimer(recursiveStaleWait)
				defer timer.Stop()
				select {
				case fresh := <-result:
					if recursiveResolutionFailed(request, fresh) {
						return stale
					}
					return fresh
				case <-timer.C:
					return stale
				case <-ctx.Done():
					return rcodeResponse(request, mdns.RcodeServerFailure, false)
				}
			}
		}
	}
	response := resolver(ctx, request)
	if response == nil || !cacheable || !recursiveResponseMatches(request, response) ||
		response.IsTsig() != nil || response.IsEdns0() != nil && len(response.IsEdns0().Option) > 0 {
		return response
	}
	c.rememberAtGeneration(generation, key, request, response)
	return response
}

func (c *recursiveResponseCache) currentInvalidationGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.invalidationGeneration
}

func (c *recursiveResponseCache) rememberAtGeneration(generation uint64, key string, request, response *mdns.Msg) {
	if response == nil || !recursiveResponseMatches(request, response) || response.IsTsig() != nil ||
		response.IsEdns0() != nil && len(response.IsEdns0().Option) > 0 {
		return
	}
	ttl, ok := recursiveResponseTTL(response)
	if !ok || ttl == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.invalidationGeneration != generation {
		return
	}
	c.setLocked(key, response, ttl)
}

func (c *recursiveResponseCache) beginRefresh(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.refreshing[key]; exists {
		return false
	}
	select {
	case c.refreshSlots <- struct{}{}:
	default:
		return false
	}
	c.refreshing[key] = struct{}{}
	return true
}

func (c *recursiveResponseCache) failureRecentlyRechecked(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	failedAt, ok := c.failedAt[key]
	if !ok {
		return false
	}
	elapsed := c.now().Sub(failedAt)
	if elapsed >= 0 && elapsed < recursiveFailureRecheck {
		return true
	}
	delete(c.failedAt, key)
	return false
}

func (c *recursiveResponseCache) finishRefresh(key string, request, response *mdns.Msg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.refreshing, key)
	<-c.refreshSlots
	if recursiveResolutionFailed(request, response) {
		c.failedAt[key] = c.now()
		return
	}
	delete(c.failedAt, key)
}

func recursiveResponseMatches(request, response *mdns.Msg) bool {
	if request == nil || response == nil || len(request.Question) != 1 || len(response.Question) != 1 {
		return false
	}
	requestQuestion, responseQuestion := request.Question[0], response.Question[0]
	return strings.EqualFold(mdns.CanonicalName(requestQuestion.Name), mdns.CanonicalName(responseQuestion.Name)) &&
		requestQuestion.Qtype == responseQuestion.Qtype && requestQuestion.Qclass == responseQuestion.Qclass
}

func recursiveCacheKey(request *mdns.Msg) (string, bool) {
	if request.Opcode != mdns.OpcodeQuery || request.IsTsig() != nil {
		return "", false
	}
	if option := request.IsEdns0(); option != nil {
		if len(option.Option) > 0 {
			return "", false
		}
	}
	question := request.Question[0]
	if question.Qclass != mdns.ClassINET || question.Qtype == 0 {
		return "", false
	}
	name := strings.ToLower(mdns.CanonicalName(question.Name))
	if name == "" {
		return "", false
	}
	dnssecOK := false
	if option := request.IsEdns0(); option != nil {
		dnssecOK = option.Do()
	}
	return name + "|" + strconv.Itoa(int(question.Qtype)) + "|" + strconv.Itoa(int(question.Qclass)) +
		"|" + strconv.FormatBool(dnssecOK) + "|" + strconv.FormatBool(request.CheckingDisabled), true
}

func (c *recursiveResponseCache) get(key string, request *mdns.Msg) *mdns.Msg {
	response, stale := c.lookup(key, request, false)
	if stale {
		return nil
	}
	return response
}

func (c *recursiveResponseCache) getStale(key string, request *mdns.Msg) *mdns.Msg {
	response, stale := c.lookup(key, request, true)
	if !stale {
		return nil
	}
	response.AuthenticatedData = false
	response.Extra = stripOPTRecords(response.Extra)
	if option := request.IsEdns0(); option != nil {
		response.SetEdns0(option.UDPSize(), option.Do())
		code := uint16(mdns.ExtendedErrorCodeStaleAnswer)
		if response.Rcode == mdns.RcodeNameError {
			code = mdns.ExtendedErrorCodeStaleNXDOMAINAnswer
		}
		response.IsEdns0().Option = append(response.IsEdns0().Option, &mdns.EDNS0_EDE{InfoCode: code})
	}
	return response
}

func (c *recursiveResponseCache) lookup(key string, request *mdns.Msg, allowStale bool) (*mdns.Msg, bool) {
	if c == nil {
		return nil, false
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	elapsed := now.Sub(entry.inserted)
	if elapsed < 0 {
		return nil, false
	}
	ttlDuration := time.Duration(entry.ttl) * time.Second
	if elapsed >= ttlDuration+maxRecursiveStaleAge {
		delete(c.entries, key)
		delete(c.failedAt, key)
		return nil, false
	}
	stale := elapsed >= ttlDuration
	if stale && !allowStale {
		return nil, false
	}
	response := entry.response.Copy()
	response.Id = request.Id
	response.Question = append([]mdns.Question(nil), request.Question...)
	decrementResponseTTLs(response, uint32(elapsed/time.Second), stale)
	return response, stale
}

func (c *recursiveResponseCache) set(key string, response *mdns.Msg, ttl uint32) {
	if c == nil || ttl == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setLocked(key, response, ttl)
}

func (c *recursiveResponseCache) setLocked(key string, response *mdns.Msg, ttl uint32) {
	inserted := c.now()
	c.version++
	version := c.version
	c.entries[key] = recursiveCacheEntry{response: response.Copy(), inserted: inserted, ttl: ttl, version: version}
	delete(c.failedAt, key)
	c.order = append(c.order, recursiveCacheOrderEntry{key: key, version: version})
	if len(c.order) > maxRecursiveCacheEntries*2 {
		order := make([]recursiveCacheOrderEntry, 0, len(c.entries))
		for _, queued := range c.order {
			if entry, exists := c.entries[queued.key]; exists && entry.version == queued.version {
				order = append(order, queued)
			}
		}
		c.order = order
	}
	for len(c.entries) > maxRecursiveCacheEntries && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		if entry, exists := c.entries[oldest.key]; exists && entry.version == oldest.version {
			delete(c.entries, oldest.key)
			delete(c.failedAt, oldest.key)
		}
	}
}

func (c *recursiveResponseCache) invalidateZones(zones []string) {
	if c == nil || len(zones) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidationGeneration++
	for key := range c.entries {
		name, _, _ := strings.Cut(key, "|")
		for _, zone := range zones {
			if name == zone || mdns.IsSubDomain(zone, name) {
				delete(c.entries, key)
				delete(c.failedAt, key)
				break
			}
		}
	}
	for key := range c.failedAt {
		name, _, _ := strings.Cut(key, "|")
		for _, zone := range zones {
			if name == zone || mdns.IsSubDomain(zone, name) {
				delete(c.failedAt, key)
				break
			}
		}
	}
}

func recursiveResponseTTL(response *mdns.Msg) (uint32, bool) {
	if response == nil || response.Truncated || response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError {
		return 0, false
	}
	if response.Rcode == mdns.RcodeNameError {
		soaFound := false
		for _, record := range response.Ns {
			if _, ok := record.(*mdns.SOA); ok {
				soaFound = true
				break
			}
		}
		if !soaFound {
			return 0, false
		}
	}
	answerFound, soaFound := len(response.Answer) > 0, false
	for _, record := range response.Ns {
		if _, ok := record.(*mdns.SOA); ok {
			soaFound = true
			break
		}
	}
	if !answerFound && !soaFound {
		return 0, false
	}
	var minimum uint32
	for _, section := range [][]mdns.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range section {
			if record == nil || record.Header() == nil || record.Header().Rrtype == mdns.TypeOPT || record.Header().Rrtype == mdns.TypeTSIG {
				continue
			}
			ttl := record.Header().Ttl
			if ttl == 0 {
				return 0, false
			}
			if soa, ok := record.(*mdns.SOA); ok && response.Rcode == mdns.RcodeNameError && soa.Minttl < ttl {
				ttl = soa.Minttl
			}
			if minimum == 0 || ttl < minimum {
				minimum = ttl
			}
		}
	}
	return minimum, minimum > 0
}

func decrementResponseTTLs(response *mdns.Msg, elapsed uint32, stale bool) {
	for _, section := range [][]mdns.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range section {
			if record == nil || record.Header() == nil || record.Header().Rrtype == mdns.TypeOPT || record.Header().Rrtype == mdns.TypeTSIG {
				continue
			}
			header := record.Header()
			if elapsed >= header.Ttl {
				if stale {
					header.Ttl = recursiveStaleTTL
				} else {
					header.Ttl = 0
				}
			} else {
				header.Ttl -= elapsed
			}
		}
	}
}

func recursiveResolutionFailed(request, response *mdns.Msg) bool {
	if response == nil {
		return true
	}
	if !recursiveResponseMatches(request, response) || response.Rcode != mdns.RcodeServerFailure || response.IsTsig() != nil {
		return false
	}
	if option := response.IsEdns0(); option != nil {
		for _, value := range option.Option {
			ede, ok := value.(*mdns.EDNS0_EDE)
			if ok && (ede.InfoCode == mdns.ExtendedErrorCodeDNSBogus || ede.InfoCode == mdns.ExtendedErrorCodeDNSSECIndeterminate) {
				return false
			}
		}
	}
	return true
}
