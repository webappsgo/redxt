package externalauth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const adCapability = "1.2.840.113556.1.4.800"

var errLDAPServiceBind = errors.New("LDAP service bind failed")
var errLDAPUserBind = errors.New("LDAP user credentials were rejected")

// LDAPIdentity contains provider-mapped values used for external account sync.
type LDAPIdentity struct {
	ExternalID string
	Username   string
	Email      string
	Name       string
	Groups     []string
	DN         string
}

// LDAPClient authenticates users against one immutable LDAP provider config.
type LDAPClient struct {
	provider         map[string]any
	mu               sync.Mutex
	blocked          time.Time
	poolMu           sync.Mutex
	pools            map[string]*ldapPool
	maxConns         int
	maxIdle          int
	identityFailures map[[32]byte]ldapFailureWindow
}

type ldapFailureWindow struct {
	started time.Time
	count   int
	blocked time.Time
}

const (
	ldapIdentityFailureLimit   = 5
	ldapIdentityFailureWindow  = 15 * time.Minute
	ldapIdentityFailureBackoff = 15 * time.Minute
)

type ldapPool struct {
	idle  chan *ldap.Conn
	slots chan struct{}
}

// NewLDAPClient validates transport and mapping configuration before use.
func NewLDAPClient(provider map[string]any) (*LDAPClient, error) {
	if provider == nil || stringValue(provider["name"]) == "" || stringValue(provider["server"]) == "" || stringValue(provider["base_dn"]) == "" || stringValue(provider["user_filter"]) == "" {
		return nil, errors.New("invalid LDAP provider configuration")
	}
	if stringValue(provider["bind_dn"]) != "" && stringValue(provider["bind_password"]) == "" {
		return nil, errors.New("LDAP bind password is required when a bind DN is configured")
	}
	mode := stringValue(provider["tls_mode"])
	if mode != "ldaps" && mode != "starttls" && mode != "none" {
		return nil, errors.New("invalid LDAP TLS mode")
	}
	server, err := url.Parse(stringValue(provider["server"]))
	if err != nil || server.Hostname() == "" || (mode == "ldaps" && server.Scheme != "ldaps") || (mode != "ldaps" && server.Scheme != "ldap") {
		return nil, errors.New("LDAP server URL does not match its TLS mode")
	}
	loopback := ldapLoopbackServer(stringValue(provider["server"]))
	if mode == "none" && !loopback {
		return nil, errors.New("plaintext LDAP is allowed only for loopback servers")
	}
	if verify, configured := provider["tls_verify"].(bool); configured && !verify && !loopback {
		return nil, errors.New("LDAP certificate verification cannot be disabled for a non-loopback server")
	}
	pool, _ := provider["pool"].(map[string]any)
	maxConns := positiveLDAPInt(pool["max_conns"], 10)
	maxIdle := positiveLDAPInt(pool["max_idle"], 5)
	if maxIdle > maxConns {
		maxIdle = maxConns
	}
	return &LDAPClient{provider: provider, pools: make(map[string]*ldapPool), maxConns: maxConns, maxIdle: maxIdle, identityFailures: make(map[[32]byte]ldapFailureWindow)}, nil
}

// Authenticate verifies a user password and returns the configured stable ID and attributes.
func (c *LDAPClient) Authenticate(ctx context.Context, username, password string) (LDAPIdentity, error) {
	if c == nil || c.provider == nil || strings.TrimSpace(username) == "" || password == "" {
		return LDAPIdentity{}, errors.New("invalid LDAP credentials")
	}
	c.mu.Lock()
	blocked := c.blocked
	c.mu.Unlock()
	if time.Now().UTC().Before(blocked) {
		return LDAPIdentity{}, errors.New("LDAP service bind is backing off")
	}
	identityKey := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	if c.identityBlocked(identityKey, time.Now().UTC()) {
		return LDAPIdentity{}, errors.New("LDAP identity authentication is backing off")
	}
	attributes, _ := c.provider["attributes"].(map[string]any)
	userAttr := mappingName(attributes, "username", "uid")
	emailAttr := mappingName(attributes, "email", "mail")
	nameAttr := mappingName(attributes, "name", "cn")
	groupsAttr := mappingName(attributes, "groups", "memberOf")
	uniqueAttr := stringValue(attributes["unique_id"])
	filter := strings.ReplaceAll(stringValue(c.provider["user_filter"]), "{username}", ldap.EscapeFilter(username))
	if filter == "" || strings.Contains(filter, "{username}") {
		return LDAPIdentity{}, errors.New("LDAP provider user filter is invalid")
	}
	requestTimeout := durationValue(c.provider["request_timeout"], 10*time.Second)
	connectTimeout := durationValue(c.provider["connect_timeout"], 5*time.Second)
	if requestTimeout <= 0 || connectTimeout <= 0 {
		return LDAPIdentity{}, errors.New("LDAP provider timeouts are invalid")
	}
	servers := []string{stringValue(c.provider["server"])}
	servers = append(servers, ldapStringList(c.provider["failover_servers"])...)
	var lastErr error
	serviceBindFailed := false
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return LDAPIdentity{}, err
		}
		identity, err := c.authenticateAt(ctx, server, username, password, filter, userAttr, emailAttr, nameAttr, groupsAttr, uniqueAttr, connectTimeout, requestTimeout)
		if err == nil {
			c.clearIdentityFailures(identityKey)
			return identity, nil
		}
		lastErr = err
		serviceBindFailed = serviceBindFailed || errors.Is(err, errLDAPServiceBind)
		if ctx.Err() != nil {
			break
		}
	}
	if serviceBindFailed {
		c.mu.Lock()
		c.blocked = time.Now().UTC().Add(durationValue(c.provider["bind_failure_backoff"], 30*time.Second))
		c.mu.Unlock()
	}
	if !serviceBindFailed && errors.Is(lastErr, errLDAPUserBind) {
		c.recordIdentityFailure(identityKey, time.Now().UTC())
	}
	return LDAPIdentity{}, fmt.Errorf("LDAP authentication failed: %w", lastErr)
}

func (c *LDAPClient) identityBlocked(key [32]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	state, ok := c.identityFailures[key]
	if !ok {
		return false
	}
	if now.Before(state.blocked) {
		return true
	}
	if !state.blocked.IsZero() || now.Sub(state.started) >= ldapIdentityFailureWindow {
		delete(c.identityFailures, key)
	}
	return false
}

func (c *LDAPClient) recordIdentityFailure(key [32]byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for existing, state := range c.identityFailures {
		if now.Sub(state.started) >= ldapIdentityFailureWindow && !now.Before(state.blocked) {
			delete(c.identityFailures, existing)
		}
	}
	if len(c.identityFailures) >= 10000 {
		var oldestKey [32]byte
		var oldest time.Time
		for existing, state := range c.identityFailures {
			if oldest.IsZero() || state.started.Before(oldest) {
				oldestKey, oldest = existing, state.started
			}
		}
		delete(c.identityFailures, oldestKey)
	}
	state, ok := c.identityFailures[key]
	if !ok || now.Sub(state.started) >= ldapIdentityFailureWindow {
		state = ldapFailureWindow{started: now}
	}
	state.count++
	if state.count >= ldapIdentityFailureLimit {
		state.blocked = now.Add(ldapIdentityFailureBackoff)
	}
	c.identityFailures[key] = state
}

func (c *LDAPClient) clearIdentityFailures(key [32]byte) {
	c.mu.Lock()
	delete(c.identityFailures, key)
	c.mu.Unlock()
}

func (c *LDAPClient) authenticateAt(ctx context.Context, server, username, password, filter, userAttr, emailAttr, nameAttr, groupsAttr, uniqueAttr string, connectTimeout, requestTimeout time.Duration) (LDAPIdentity, error) {
	connection, release, err := c.serviceConnection(ctx, server, connectTimeout, requestTimeout)
	if err != nil {
		return LDAPIdentity{}, err
	}
	var operationErr error
	pooled := true
	defer func() {
		if pooled {
			release(operationErr)
		}
	}()
	if uniqueAttr == "" {
		rootDSE := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(requestTimeout.Seconds()), false, "(objectClass=*)", []string{"supportedCapabilities"}, nil)
		result, err := connection.Search(rootDSE)
		if err != nil {
			operationErr = err
			return LDAPIdentity{}, err
		}
		uniqueAttr = "entryUUID"
		if len(result.Entries) > 0 && hasLDAPValue(result.Entries[0].GetAttributeValues("supportedCapabilities"), adCapability) {
			uniqueAttr = "objectGUID"
		}
	}
	search := ldap.NewSearchRequest(stringValue(c.provider["base_dn"]), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(requestTimeout.Seconds()), false, filter, []string{userAttr, emailAttr, nameAttr, groupsAttr, uniqueAttr}, nil)
	result, err := c.searchPaged(connection, search, pageSizeFromProvider(c.provider), make(map[string]struct{}), 0)
	if err != nil || len(result.Entries) != 1 {
		operationErr = err
		return LDAPIdentity{}, errors.New("LDAP user lookup failed")
	}
	entry := result.Entries[0]
	identity := LDAPIdentity{DN: entry.DN, Username: entry.GetAttributeValue(userAttr), Email: entry.GetAttributeValue(emailAttr), Name: entry.GetAttributeValue(nameAttr), Groups: entry.GetAttributeValues(groupsAttr)}
	pageSize := uint32(positiveLDAPInt(c.provider["page_size"], 500))
	if pageSize == 0 {
		pageSize = 500
	}
	nested, _ := c.provider["nested_groups"].(bool)
	if nested || len(identity.Groups) == 0 {
		groups, groupErr := c.lookupLDAPGroups(connection, stringValue(c.provider["base_dn"]), entry.DN, identity.Groups, pageSize, requestTimeout)
		if groupErr != nil {
			operationErr = groupErr
			return LDAPIdentity{}, errors.New("LDAP group lookup failed")
		}
		identity.Groups = groups
	}
	if uniqueAttr == "objectGUID" {
		identity.ExternalID = canonicalObjectGUID(entry.GetRawAttributeValue(uniqueAttr))
	} else {
		identity.ExternalID = entry.GetAttributeValue(uniqueAttr)
	}
	if identity.ExternalID == "" || len(identity.ExternalID) > 255 || identity.Username == "" {
		return LDAPIdentity{}, errors.New("LDAP entry is missing a required mapped attribute")
	}
	release(nil)
	pooled = false
	userConnection, err := c.connect(server, connectTimeout, requestTimeout)
	if err != nil {
		return LDAPIdentity{}, err
	}
	defer func() { _ = userConnection.Close() }()
	if err := userConnection.Bind(entry.DN, password); err != nil {
		return LDAPIdentity{}, errLDAPUserBind
	}
	return identity, nil
}

func (c *LDAPClient) lookupLDAPGroups(connection *ldap.Conn, baseDN, userDN string, direct []string, pageSize uint32, timeout time.Duration) ([]string, error) {
	groups := append([]string(nil), direct...)
	visited := make(map[string]struct{}, len(groups))
	queue := append([]string(nil), direct...)
	if len(queue) == 0 {
		queue = append(queue, userDN)
	}
	for _, group := range groups {
		visited[strings.ToLower(group)] = struct{}{}
	}
	for len(queue) > 0 {
		memberDN := queue[0]
		queue = queue[1:]
		escaped := ldap.EscapeFilter(memberDN)
		filter := "(|(member=" + escaped + ")(uniqueMember=" + escaped + "))"
		request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(timeout.Seconds()), false, filter, []string{"cn"}, nil)
		result, err := c.searchPaged(connection, request, pageSize, make(map[string]struct{}), 0)
		if err != nil {
			return nil, err
		}
		for _, entry := range result.Entries {
			key := strings.ToLower(entry.DN)
			if key == "" {
				continue
			}
			if _, exists := visited[key]; exists {
				continue
			}
			visited[key] = struct{}{}
			groups = append(groups, entry.DN)
			queue = append(queue, entry.DN)
		}
	}
	return groups, nil
}

func (c *LDAPClient) searchPaged(connection *ldap.Conn, request *ldap.SearchRequest, pageSize uint32, visited map[string]struct{}, depth int) (*ldap.SearchResult, error) {
	result, err := connection.SearchWithPaging(request, pageSize)
	if err != nil || len(result.Referrals) == 0 || !ldapBool(c.provider["follow_referrals"]) {
		return result, err
	}
	for _, referral := range result.Referrals {
		if depth >= 5 {
			return nil, errors.New("LDAP referral hop limit exceeded")
		}
		parsed, parseErr := url.Parse(referral)
		if parseErr != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, errors.New("LDAP referral URL is invalid")
		}
		mode := stringValue(c.provider["tls_mode"])
		if (mode == "ldaps" && parsed.Scheme != "ldaps") || (mode != "ldaps" && parsed.Scheme != "ldap") {
			return nil, errors.New("LDAP referral transport does not match provider policy")
		}
		if mode == "none" && !ldapLoopbackServer(parsed.String()) {
			return nil, errors.New("plaintext LDAP referral is allowed only for loopback servers")
		}
		key := strings.ToLower(parsed.String())
		if _, exists := visited[key]; exists {
			return nil, errors.New("LDAP referral loop detected")
		}
		visited[key] = struct{}{}
		referralConn, connectErr := c.connect(parsed.String(), durationValue(c.provider["connect_timeout"], 5*time.Second), durationValue(c.provider["request_timeout"], 10*time.Second))
		if connectErr != nil {
			return nil, connectErr
		}
		if bindDN := stringValue(c.provider["bind_dn"]); bindDN != "" {
			if bindErr := referralConn.Bind(bindDN, stringValue(c.provider["bind_password"])); bindErr != nil {
				_ = referralConn.Close()
				return nil, errLDAPServiceBind
			}
		}
		referralRequest := *request
		if parsed.Path != "" && parsed.Path != "/" {
			referralRequest.BaseDN, parseErr = url.PathUnescape(strings.TrimPrefix(parsed.EscapedPath(), "/"))
			if parseErr != nil {
				_ = referralConn.Close()
				return nil, errors.New("LDAP referral base DN is invalid")
			}
		}
		referralResult, searchErr := c.searchPaged(referralConn, &referralRequest, pageSize, visited, depth+1)
		_ = referralConn.Close()
		if searchErr != nil {
			return nil, searchErr
		}
		result.Entries = append(result.Entries, referralResult.Entries...)
	}
	return result, nil
}

func ldapBool(value any) bool {
	flag, _ := value.(bool)
	return flag
}

func pageSizeFromProvider(provider map[string]any) uint32 {
	return uint32(positiveLDAPInt(provider["page_size"], 500))
}

func (c *LDAPClient) serviceConnection(ctx context.Context, server string, connectTimeout, requestTimeout time.Duration) (*ldap.Conn, func(error), error) {
	c.poolMu.Lock()
	pool := c.pools[server]
	if pool == nil {
		pool = &ldapPool{idle: make(chan *ldap.Conn, c.maxIdle), slots: make(chan struct{}, c.maxConns)}
		c.pools[server] = pool
	}
	c.poolMu.Unlock()
	select {
	case connection := <-pool.idle:
		if connection.IsClosing() {
			_ = connection.Close()
			<-pool.slots
			return c.serviceConnection(ctx, server, connectTimeout, requestTimeout)
		}
		return connection, func(err error) { c.releaseServiceConnection(pool, connection, err) }, nil
	default:
	}
	select {
	case pool.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	connection, err := c.connect(server, connectTimeout, requestTimeout)
	if err != nil {
		<-pool.slots
		return nil, nil, err
	}
	if bindDN := stringValue(c.provider["bind_dn"]); bindDN != "" {
		if err := connection.Bind(bindDN, stringValue(c.provider["bind_password"])); err != nil {
			_ = connection.Close()
			<-pool.slots
			return nil, nil, errLDAPServiceBind
		}
	}
	return connection, func(err error) { c.releaseServiceConnection(pool, connection, err) }, nil
}

func (c *LDAPClient) releaseServiceConnection(pool *ldapPool, connection *ldap.Conn, operationErr error) {
	if operationErr == nil && !connection.IsClosing() {
		select {
		case pool.idle <- connection:
			return
		default:
		}
	}
	_ = connection.Close()
	<-pool.slots
}

func (c *LDAPClient) connect(server string, connectTimeout, requestTimeout time.Duration) (*ldap.Conn, error) {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("invalid LDAP server URL")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()}
	if value, configured := c.provider["tls_verify"].(bool); configured && !value {
		tlsConfig.InsecureSkipVerify = true
	}
	connection, err := ldap.DialURL(server, ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return nil, err
	}
	connection.SetTimeout(requestTimeout)
	if stringValue(c.provider["tls_mode"]) == "starttls" {
		if err := connection.StartTLS(tlsConfig); err != nil {
			_ = connection.Close()
			return nil, err
		}
	}
	return connection, nil
}

func ldapLoopbackServer(server string) bool {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	if strings.EqualFold(parsed.Hostname(), "localhost") {
		return true
	}
	addresses, err := net.LookupIP(parsed.Hostname())
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			return false
		}
	}
	return true
}

func mappingName(values map[string]any, key, fallback string) string {
	if value := stringValue(values[key]); value != "" {
		return value
	}
	return fallback
}

func ldapStringList(value any) []string {
	switch values := value.(type) {
	case []string:
		return values
	case []any:
		result := make([]string, 0, len(values))
		for _, item := range values {
			if text, ok := item.(string); ok && text != "" {
				result = append(result, text)
			}
		}
		return result
	default:
		return nil
	}
}

func hasLDAPValue(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func canonicalObjectGUID(value []byte) string {
	if len(value) != 16 {
		return ""
	}
	canonical := []byte{value[3], value[2], value[1], value[0], value[5], value[4], value[7], value[6], value[8], value[9], value[10], value[11], value[12], value[13], value[14], value[15]}
	encoded := hex.EncodeToString(canonical)
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func positiveLDAPInt(value any, fallback int) int {
	if number, ok := value.(int); ok && number > 0 {
		return number
	}
	if number, ok := value.(int64); ok && number > 0 {
		return int(number)
	}
	if number, ok := value.(float64); ok && number > 0 {
		return int(number)
	}
	return fallback
}
