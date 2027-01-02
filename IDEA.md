
## Project description

**redxt** is a fully standards-compliant DNS, DHCP, PXE/network-boot, and TFTP platform that replaces BIND/named, Unbound, Pi-hole, Technitium, AdGuard Home, acme-dns, ISC DHCP, iVentoy, Pixiecore, netboot services, standalone TFTP servers, and hosted services like DuckDNS, No-IP, DynDNS, FreeDNS, and redirect.center with one self-hosted application. Its server provides authoritative DNS, recursive resolution, forwarding, DNS firewall, hosted dynamic DNS, complete RFC 2136 DNS UPDATE service and client support, DHCPv4/v6 address assignment, PXE boot catalogs, TFTP and HTTP(S) image delivery, HTTP redirects, and DNS-distributed data. Companion CLI and data-plane agent binaries provide operator access and distributed network services. The former **cvedex** project is fully absorbed into redxt as the flagship dataset of its data-zones engine; cvedex no longer exists as a separate application.

It targets self-hosters, SMBs, and enterprises who want one DNS daemon for everything, deployable by users with low assumed technical knowledge, with sane defaults and full customizability. ISC BIND formats (named.conf, master zone files) are the canonical interchange standard: a working named deployment migrates with zero hand-editing.

All DNS, DHCP, and TFTP roles are available without requiring an external service. The product serves homelabs through enterprise networks with built-in HA and clustering.

**Reference deployment**: the official site and flagship public instance run at **redxt.us** (serving `redxt.us` and `*.redxt.us`); **ns1.redxt.us** and **ns2.redxt.us** are cluster nodes. The public DDNS provider, redirect engine, and data zones (including cvedex) operate under this domain.

## Project variables

project_name:    redxt
project_org:     webappsgo
# FROZEN — equals project_name on first install, never changes
internal_name:   redxt
# FROZEN — equals project_org
internal_org:    webappsgo
app_name:        redxt
official_site:   redxt.us
license:         MIT
language:        go
maintainer_name: webappsgo
maintainer_email: git-admin@casjaysdev.pro

## Business logic

### Product scope & non-goals

**Scope: integrated DNS, DHCP, and TFTP network services.** The product provides authoritative DNS (primary/secondary), recursive resolution, forwarding, hybrid/split-horizon views, DNS firewall/blocking, hosted dynamic DNS, DHCPv4/v6 address assignment, TFTP network boot, HTTP redirects, RDAP/WHOIS, and published data zones, plus the HA, clustering, agents, security, and management features those roles need. A Terraform provider is a first-class deliverable from v1.

Every shipped protocol implements all normative requirements in every applicable RFC, update, and current erratum; support is never declared for only a convenient subset of a protocol. The table is a starting inventory, not a limit on applicable specifications:

| Area | RFCs |
|---|---|
| Core protocol | 1034, 1035, 2181, 2308, 2317, 3597, 6891 (EDNS0), 7766 (TCP), 7873 (Cookies), 8020, 8482 (ANY), 8914 (Extended Errors) |
| Transfers & sync | 1995 (IXFR), 1996 (NOTIFY), 5936 (AXFR), 8945 (TSIG), 3645 (GSS-TSIG), 9103 (XoT), 9432 (catalog zones), 8976 (ZONEMD) |
| Dynamic update | 2136, 2845 (TSIG auth for updates), 3007 |
| DNSSEC | 4033–4035, 5155, 6605, 6840, 8080, 8198, 8624, 7344, 8078, 8901, 9276 |
| Encrypted transports | 7858 (DoT), 8484 (DoH), 9250 (DoQ); DNSCrypt (non-RFC, v2 protocol) |
| Service binding & discovery | 9460 (SVCB/HTTPS), 9461, 9462 (DDR), 9463 (DNR-ready) |
| Resolver behavior | 9156 (QNAME minimization), 6147 (DNS64), 8806 (hyperlocal root), 8767 (serve-stale), 7871 (ECS) |
| Privacy | 7830/8467 (padding), 9076 |
| Special-use | 6761, 7686 (.onion) |
| RDAP | 7480, 7481, 9082, 9083 |
| DHCPv4 | 2131, 2132, 3046, 3074, 3396, 4361, 4578 (PXE client architecture), 4701–4703 (DHCP/DNS interaction), 6842; all applicable DHCPv4 option and relay specifications |
| DHCPv6 | 3646 (DNS options), 4704 (client FQDN), 5970 (boot parameters), 6939 (client link-layer address), 8156 (failover), 8415; all applicable DHCPv6 option and relay specifications |
| Dynamic update and DHCP/DNS integration | 2136 (complete DNS UPDATE protocol), 2845/8945 (TSIG), 3007 (secure dynamic update), 4701–4704; all applicable authentication, prerequisite, response, and error semantics |
| TFTP and network boot | 854 (NVT-ASCII), 1350, 2347 (option extension), 2348 (block size), 2349 (timeout and transfer size), 7440 (window size), 4578 (PXE architecture negotiation), 5970 (DHCPv6 boot parameters); applicable current updates and errata |

BIND-style Response Rate Limiting (RRL) and per-client/per-zone throttles are also in scope.

**Non-goals (explicit):**

- **Not an mDNS/LLMNR reflector** — local discovery is out of scope.
- **Not an NTP server, registrar, CDN, reverse proxy, mail server, or packet firewall** — redxt hosts the records (MX, SPF, DKIM, DMARC, TLSA, CAA) and filters DNS answers, nothing else. HTTP serving is limited to the public service hosts listed below.
- **Not a downstream DNS load balancer (dnsdist)** — balancing across upstreams is the forwarder policy engine; balancing across redxt instances is clustering/agents; fronting third-party DNS pools is explicitly rejected. The supported pattern for legacy servers is migration (AXFR them in, retire them).
- **No plugins or installable apps** — extensions are provided through data zones, RPZ, REST APIs, webhooks, and notifications.
- **No org change-approval workflow** — versioning, audit trail, and role separation cover shared-org safety.
- **No AI/ML** — rule-based logic only (including the tunneling-detection rules).
- **No outbound telemetry, no cloud dependency, no monetization, no feature tiers** — every feature for every deployment size.
- **Not a byte-for-byte redirect.center/txtdirect clone** — redxt supports both projects' CNAME-encoded and TXT-directive DNS record schemes; txtdirect's `proxy` type is excluded because reverse-proxying is outside the product scope.

#### Server roles

Each zone and listener can use its own role and policy settings.

- **Authoritative** — primary/secondary hosting for any number of zones with full transfer, NOTIFY, and dynamic-update support.
- **Recursive resolver** — full iterative resolution from root hints with DNSSEC validation, QNAME minimization, aggressive negative caching (RFC 8198), serve-stale (RFC 8767), **cache prefetch** of popular expiring entries, **DNS64** (RFC 6147), and **hyperlocal root** (RFC 8806) serving the root zone locally.
- **Forwarder** — see "Forwarders & upstream policy".
- **DHCP server** — first-party DHCPv4 and DHCPv6 service manages network address pools, reservations, leases, relay operation, client options, and PXE/UEFI boot selection. Lease lifecycle integrates with authoritative DNS A/AAAA/PTR records using the applicable DHCP/DNS standards. The public health response reports a separate noncritical listener check for each enabled DHCP family. DHCP clients and relay agents are untrusted; relay identity, client identifiers, and scope boundaries are validated. DHCPv4 reservation identifiers use `cid:` followed by lowercase hexadecimal bytes of RFC 2132 option 61, or `hw:` followed by the two-digit lowercase hexadecimal BOOTP hardware type, a colon, and the lowercase hexadecimal client hardware address when option 61 is absent. DHCPv6 reservation identifiers use `duid:` followed by the lowercase hexadecimal bytes of the opaque RFC 8415 DUID, then `:iaid:` and the IA_NA IAID as eight lowercase hexadecimal digits. These canonical forms preserve binary identities and make database, API, and packet matching deterministic.
- **TFTP and PXE server** — first-party, read-only TFTP serves configured boot assets to authorized network clients. A Server Admin-managed source CIDR allowlist controls TFTP requests only. Its default permits RFC 1918 IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and IPv6 unique-local addresses (`fc00::/7`); operators may replace this with one or more valid IPv4/IPv6 CIDRs or the `all` alias (`0.0.0.0/0` plus `::/0`). Server Admins manage assets through the Admin UI by upload or importing an operator-provided download URL; the catalog supports architecture-specific boot profiles for x86/AMD, x86_64/AMD64, ARM, and ARM64/AArch64, including Windows installation media through supported PXE boot workflows. A Windows ISO profile uses an architecture-matched, Admin-managed iPXE binary as its initial firmware asset and a generated profile-specific iPXE script that HTTP-SAN boots the published raw ISO; both the script and ISO obey the profile's independent HTTP(S) CIDR policy. The server leaves ISO contents unchanged, and PXE clients cannot modify the asset. TFTP is suitable for firmware loaders and small boot files; large images and installer content can be delivered over HTTP(S) from redxt when the boot workflow supports it. HTTP(S) downloads follow boot-profile access controls and are not affected by the TFTP CIDR allowlist. Network clients cannot upload or modify served assets.
- **HA and clustering** — DNS, DHCP, TFTP, PXE catalogs, and HTTP(S) boot assets operate as one managed platform across eligible nodes; configuration and asset revisions are coordinated, and lease ownership/failover prevents competing nodes from assigning the same address.
- **Hybrid / split-horizon with views** — per-client-ACL zone sets and per-zone view answers; local zones authoritative, the rest recursed or forwarded.
- **Redirect engine** — supports redirect.center-compatible CNAME-encoded targets and txtdirect-compatible TXT directives. CNAME targets can specify a destination, protocol, path, query, and status code. TXT directives can specify a destination, status code, path behavior, `go-import` discovery metadata, Docker registry redirects, custom headers, and reusable shared rules. Both modes support parking pages and DNS answer rewrites; reverse-proxying is out of scope.
  - **Shared behavior across modes**: self-redirect loop detection, a configurable path/host blocklist (redirect.center's "guardian" pattern generalized into the existing filtering/policy engine and per-org reserved-name rules), fallback-on-parse-error to a configured default rather than a hard error, and DNS-level answer rewrites (NXDOMAIN rewrites, answer overrides) as a third, non-HTTP redirect primitive.
  - **Parking**: per-hostname customizable parking pages for DDNS hosts (No-IP offline-mode equivalent), independent of which redirect mode created the record.
  - **Precedence**: CNAME-encoded mode wins when a name has both, reflecting redirect.center as the primary replacement target (BIND + redirect.center is the stated primary use case); the TXT directive is only consulted when no CNAME-encoded target resolves.
- **Data zones** — serves curated datasets as DNS zones, with DNSSEC signing, HTTP redirects, a JSON gateway, and full-text search. Public content rules register immutable record types: `cve` uses the canonical CVE identifier and `dataset` uses the organization dataset record's immutable database ID, never its mutable key or URL. **cvedex is the flagship dataset**: CVE IDs use `YYYY-NNNNN.<zone>` labels (default zone `cve.`); future datasets may include MAC vendors, ASN, and TLD metadata.
- **Tor** — `.onion` resolution (and `.exit` handling) per RFC 7686, optional resolution egress through Tor, optional exposure of the server (DNS + UI) as a hidden service; a special case of the generalized outbound proxy support (SOCKS5/HTTP).
- **I2P eepsite** — optional server-side `.b32.i2p` hosting through either a dedicated app-managed i2pd process or a configured external SAM bridge. The app owns the persistent destination key and forwards streams only to its local HTTP listener; it does not provide relay, exit, or client-proxy service.
- **I2P eepsite** — optional server-side `.b32.i2p` hosting through either a dedicated app-managed i2pd process or a configured external SAM bridge. The app owns the persistent destination key and forwards streams only to its local HTTP listener; it does not provide relay, exit, or client-proxy service.

#### Records & zone features

- **Record types**: all standard types plus **ALIAS/ANAME** (apex CNAME flattening as a first-class type), generic RFC 3597 unknown-type handling, SVCB/HTTPS (RFC 9460), TLSA/SSHFP/CAA/CERT/SMIMEA.
- **Wildcard records**: standard DNS wildcard hostnames (e.g. `*.example.com`) are a required, first-class capability — not an add-on.
- **Health-checked failover records**: answer sets resolve only to monitored-healthy targets (TCP/HTTP/ICMP probes), with **weighted round-robin** and **geo-aware** answer selection using the always-on GeoIP service when location data is available.
- **Zone templates**: create zones from blueprints with variables (SOA conventions, NS/mail/SPF/DKIM/DMARC/CAA blocks, etc.); templates are org-scoped with instance-level defaults.
- **Automatic PTR management**: reverse zones and PTR records created/maintained from forward records, including **classless reverse delegation (RFC 2317)** for sub-/24 allocations.
- **Local quick records**: Pi-hole-style host→IP and local-CNAME entries without creating a full zone.
- **Scheduled record changes**: queue changes for a maintenance window with optional auto-revert after a set duration.
- **SOA serial policy** per zone: date-based `YYYYMMDDnn` (default), unixtime, or plain increment — always auto-managed.
- **Secondary zone masters**: each secondary zone stores one or more canonical master endpoints. The Admin UI and zone API accept a hostname, IP address, or `host:port` per entry; omitted ports default to 53. Empty or invalid master lists are rejected for secondary zones. This configuration supplies the source relationship for authenticated NOTIFY and AXFR/IXFR synchronization; it does not infer master addresses from the zone's SOA record. A secondary uses the unique active organization TSIG key with an unrestricted transfer grant for the exact zone; missing or ambiguous credentials fail closed. It refreshes at the received SOA refresh interval, retries failures at the SOA retry interval, and authenticated NOTIFY requests an immediate refresh without resetting the last successful transfer clock. Once the received SOA expire interval has elapsed since the last successful transfer, the secondary stops answering authoritatively until a complete transfer succeeds. A complete transfer updates the secondary SOA, records, and immutable zone history atomically; pending zones are not served while ownership verification is incomplete. Transferred DNSSEC signatures and NSEC/NSEC3 denial proofs are preserved and served as supplied by the master; secondaries do not locally resign transferred data.
- **Additional NOTIFY targets**: primary zones may configure up to 16 explicit `also_notify` host, IP, or `host:port` endpoints. The default port is 53. These endpoints receive TSIG-signed NOTIFY alongside apex NS targets; private unicast addresses are allowed only when explicitly configured. Apex NS targets continue to require public unicast addresses.
- **SOA TTLs**: store and serve the SOA RR TTL separately from the SOA MINIMUM field used for negative caching; BIND import/export and RFC 2136 updates preserve both values.
- **IDN**: Unicode names throughout UI/API, punycode on the wire.
- **Zone versioning**: full history with diff and rollback; optional git synchronization publishes zone changes in BIND format.

#### ISC BIND compatibility & migration

- **Live migration network access**: `dns.migration.allow_private_targets` defaults to `false`. When enabled, live AXFR migration may reach RFC 1918 IPv4 and IPv6 unique-local addresses; loopback, link-local, multicast, unspecified, carrier-grade NAT, and cloud metadata destinations remain refused.
- **Zone files**: full RFC 1035 master-file syntax — `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`, multi-line parentheses, multi-string TXT, comments preserved on round-trip, wildcards, RFC 3597 generic syntax. Import and export.
- **Root hints** (RFC 8109 priming): recursive service starts with a usable root-hints set and refreshes it monthly. A failed refresh leaves the last usable set available.
- **named.conf and zone files**: support BIND keys, ACLs, options, logging categories, controls, and zone declarations, with a migration report for anything unmappable. Operators may keep these files synchronized with managed settings and zone data; conflicting concurrent changes are shown for review instead of silently overwritten.
- **Production primary/secondary migration**: import must preserve each zone's primary or secondary role, its configured master relationship, transfer authorization, update-key scope, NOTIFY behavior, and secondary update forwarding. Secondary zone data remains sourced from its configured primary; importing a secondary must not silently turn it into a writable primary. The migration report calls out any role, ACL, key, transfer, or update behavior that cannot map safely. The zone-import API accepts `kind: "secondary"` with explicit `primaries` and no `master_file`; it creates a pending secondary configuration with zero copied records so the configured primary remains authoritative. Primary imports require the BIND master file and default to `kind: "primary"`.
- **Production record coverage**: the compatibility profile includes public and internal/split-horizon zones, wildcard owners, and the A, AAAA, CNAME, MX, TXT, SRV, and CAA records used for host addressing, mail authentication, service discovery, and certificate authorization. Preserve these records through import/export. Permissive global recursion, update, or transfer settings are surfaced for explicit operator review and are never silently enabled.
- **One-command migration wizard**: point redxt at a live named server — it AXFRs every zone, parses named.conf, recreates keys/ACLs/policies, and produces the report. The same wizard handles the other importers.
- **Other importers**: dnsmasq, Unbound local-zone/local-data, Pi-hole Teleporter, Technitium, PowerDNS, Knot/NSD, tinydns/djbdns, Windows DNS, hosted-provider BIND exports (Cloudflare, Route 53, ...). Exports: BIND master files, JSON, CSV.
- **rndc protocol**: existing `rndc` clients and configuration work with redxt for reload, freeze/thaw, retransfer, notify, flush, key management, and statistics. These operations are also available through redxt's management interface. Operators may import existing `rndc` credentials during migration.
- **Configuration and zone validation**: users can validate BIND-style configuration, zone syntax and delegation, and root-hints data. Reports identify errors and return a failing status when validation fails.

#### TSIG, GSS-TSIG & keys

- **TSIG algorithms**: HMAC-SHA512 **(default)**, SHA384, SHA256, SHA224, SHA1, MD5 (legacy interop only). SIG(0) is supported for authenticated DNS UPDATE requests: verify the exact request wire signature with a registered public KEY RR for its signer name, then apply the same zone, action, name, type, expiry, and audit policy used for other update identities. Reject a request containing both TSIG and SIG(0), or a SIG RR that is not a transaction signature.
- **GSS-TSIG (RFC 3645)**: secure dynamic updates from AD domain-joined Windows clients and DCs, with identity-scoped update policies.
- Key generation, rotation, expiry from UI/CLI/API; keys usable in ACLs with named semantics (`allow-update { key "dhcp-key"; }`) on updates, transfers, and NOTIFY.

#### Dynamic DNS

- **ISC-style (RFC 2136/3007)**: complete RFC 2136 DNS UPDATE protocol behavior, including all update sections, prerequisites, record-set operations, response codes, and UDP/TCP transport behavior, secured with TSIG, GSS-TSIG, or SIG(0) and per-zone/per-identity `update-policy` grants. Secondary updates are forwarded to the primary over authenticated channels. Existing clients such as `nsupdate`, ISC dhcpd, Kea, certbot `dns-rfc2136`, routers, and compatible operating-system clients work without a redxt-specific agent. `redxt-cli` can also act as a standards-compliant RFC 2136 client using scoped credentials.
- **Provider mode (DuckDNS / No-IP / DynDNS / FreeDNS replacement)**:
  - **Self-service subdomains** under operator-designated parent zones, governed by the instance registration mode (invite default) plus per-user quotas and reserved names.
  - **Update API compatibility**: DynDNS2, No-IP, DuckDNS, FreeDNS, and a native JSON endpoint — existing routers, ddclient, inadyn, and DuckDNS containers migrate by changing URL and token. The DuckDNS-compatible endpoint accepts domain, token, address, optional TXT, and clear parameters.
- **Client compatibility**: DDNS updates work from compatible existing clients regardless of whether they use a standard RFC 2136 DNS UPDATE client, a provider-compatible HTTP client, or `redxt-cli`; no client is required to use the redxt web UI.
  - **Records**: A/AAAA with auto-detected client IP (dual v4+v6), TXT for ACME DNS-01 on dynamic hosts, optional MX at the dynamic hostname, and an optional CNAME alias at a separately named owner. The alias must be within the same configured DDNS parent zone, point to the dynamic hostname, and cannot share its owner with any other record type. Provider updates change only the dynamic hostname's A/AAAA/TXT records; they never replace the alias.
  - **Parking**: per-hostname customizable offline/parking page via the redirect engine.
  - **Lifecycle**: per-token scoping, update history, stale-host expiry with warnings, rotation/revocation.

#### ACME / certificates

- **DNS-01 for others**: acme-dns-compatible REST API plus RFC 2136, with credentials restricted to `_acme-challenge` names.
- **Itself**: built-in ACME client for DoT/DoH/DoQ/UI/redirector certificates, including automatic DNS-01 issuance/renewal for hosted custom domains (self-signed fallback, auto-renewal); can be disabled.
- **DANE/TLSA** generation and maintenance from certificates; CAA hosting with validation.

#### Transports & modern DNS

- **Listeners**: Do53 UDP/TCP, DoT (RFC 7858), DoH on HTTP/2 + HTTP/3 (RFC 8484), DoQ (RFC 9250), **DNSCrypt**, DHCPv4/v6, and TFTP. Encrypted DNS listeners on by default with automatic certificates.
- **Bind addresses**: DNS listeners default to the server's configured listen address; an operator may configure a dedicated DNS address for a separate data-plane interface. DoH shares the existing HTTP(S) listener. DNS remains on its standard protocol ports.
- **Discovery**: DDR (RFC 9462), SVCB/HTTPS (RFC 9460/9461), and DNR-ready (RFC 9463) integrate with the built-in DHCP services.
- **Upstream**: forwarders and transfers over TLS (XoT, RFC 9103); upstream transports include Do53, DoT, DoH, DoQ, DNSCrypt; egress optionally via SOCKS5/HTTP proxy or Tor.
- **ECS (RFC 7871)**: inbound honored for geo-aware authoritative answers when location data is available; **outbound to forwarders off by default** (scope-0/stripped), admin-enableable with prefix anonymization (/24 v4, /56 v6).

#### Forwarders & upstream policy

- **Built-in catalog**: profiles for **Cloudflare** (standard — *default primary* — plus Malware 1.1.1.2 and Family 1.1.1.3), **Google** (*default secondary*; unfiltered like Cloudflare so failover never changes what resolves), **Quad9** (filtered 9.9.9.9 / unfiltered 9.9.9.10), **OpenDNS** (standard/FamilyShield), **AdGuard DNS** (standard/Family), **dns0.eu**, **Mullvad**, and **Custom** (any endpoint, any transport). Profiles provide Do53, DoT, and DoH endpoints where supported.
- **Primary + secondary pair required** (must differ; chosen in setup wizard). Rollover on timeout, SERVFAIL streaks, or sustained latency past threshold; continuous health probes; automatic fail-back to primary after a cooldown (no flapping).
- **Recursion ACL settings**: `dns.recursion.allowed_cidrs` adds canonical IPv4/IPv6 network prefixes to the built-in RFC 1918 and IPv6 ULA client ranges. `dns.recursion.allow_any` defaults to `false`; setting it to `true` explicitly exposes recursion to all clients and must display a public-resolver abuse warning in the Admin UI. Invalid CIDRs fall back to the next configuration layer under AI.md PART 12.
- **Conditional forwarding** by subnet, domain, TLD, or regex; per-client-group pair overrides; local cache layer in front of forwarding.
- **Forwarding scope**: forwarding completes answers redxt itself doesn't hold — either no record at all, or a record type it isn't authoritative for on a zone it does hold — it is not general-purpose open recursion for arbitrary third-party domains (see "Open-resolver amplification/reflection" in Threat model).

#### DNSSEC

- **Required by default**: every zone redxt is authoritative for is signed automatically — see Security decisions & exceptions #13.
- **Validation**: on by default, RFC 6840-compliant, algorithms per RFC 8624 (ECDSA RFC 6605, Ed25519/Ed448 RFC 8080); validate-except is auto-seeded for `onion`/`exit`. Server Admins may add explicit negative trust anchors only after confirming a DNSSEC failure, with a reason and RFC 3339 creation/expiry times. Each anchor affects only its zone and descendants, expires within seven days, suppresses AD, is checked hourly with a DNSSEC-validating SOA query, and is removed on secure recovery or expiry with affected recursive cache entries invalidated and the change audited.
- **Signing**: one-click and automatic, KSK/ZSK or CSK, automated rollovers, NSEC/NSEC3 (RFC 5155, params per RFC 9276), CDS/CDNSKEY publication (RFC 7344/8078), DS display/export for manual registrars. A ZSK replacement is prepublished for the longest zone RR TTL before activation. At activation, the previous ZSK stops signing and remains published until its signatures and cached RRsets can expire (24-hour signature validity plus the longest zone RR TTL). The hourly `dnssec_integrity` task advances these audited transitions. KSK/CSK replacements remain published until parent DS changes are coordinated; they are not retired automatically while the parent still references them.
- **Integrity & monitoring**: ZONEMD (RFC 8976); **RRSIG-expiry monitoring with alerts**, DS/DNSKEY parent-mismatch detection, and **domain-expiry monitoring via RDAP** for org domains — all wired to the notification channels. The built-in `dnssec_integrity` task runs hourly, checks parent DS records against published or active KSK/CSK keys, queries each zone's SOA with DNSSEC enabled to observe its RRSIG expiry, and uses the IANA RDAP bootstrap data to check each registrable org domain once per day, retrying registry failures hourly. It records match and expiry transitions and alerts once per signature inside the six-hour RRSIG window or per domain inside a 30-day registration-expiry window. Registry lookup failures are recorded separately and notify once when a monitoring gap begins; failed lookups do not change the last known expiry or DS match state. Only HTTPS registry endpoints are used; IANA-listed HTTP endpoints are attempted over HTTPS.

#### Filtering & policy (Pi-hole replacement)

- **Blocklists**: hosts-file, Adblock-style, domain, wildcard, regex formats; scheduled auto-update with checksums; per-list stats and block attribution.
- **RPZ**: consume standard feeds (full triggers/actions) and publish redxt policy as an RPZ zone for downstream resolvers.
- **Client groups**: per-client/per-subnet policy groups (blocklists, forwarder pairs, schedules); identify clients by IP, subnet, or a stable credential ID. DoH credentials use HTTP Bearer authentication; DoT credentials use an operator-registered SHA-256 fingerprint of the TLS client certificate. A credential ID remains stable when its DoH secret rotates. A credential may enable either or both transports; its raw DoH secret is returned once and only its SHA-256 digest is stored. The DoT TLS listener requests a client certificate optionally and authorizes it only when the SHA-256 fingerprint of the presented leaf certificate matches a registered credential; it stores no certificate or private key. Credential create, rotate, and revoke operations are audited. Client groups may match a credential ID, which takes precedence over exact-IP and most-specific-subnet matches. A presented but invalid DoH credential fails with HTTP 401; a presented but unregistered DoT client certificate receives DNS REFUSED. Requests without credentials continue through the IP/subnet policy path.
- **Actions**: NXDOMAIN, NODATA, REFUSED, null IP, custom answer, redirect; allowlists; temporary "disable blocking for N minutes" globally or per client.
- **Safe modes**: safe-search enforcement and family-filter upstream profiles as toggles.
- **Tunneling detection**: rule-based (entropy, length, NXDOMAIN floods, unique-subdomain rate) with alerts and optional throttle actions.

#### Clustering, agents & CLI

Cluster nodes use authenticated membership, shared secrets, heartbeats, and primary election. A minority partition cannot accept management writes; DNS query service continues from each node's available data. redxt-specific behavior:

- **Cluster nodes**: every node serves every assigned zone authoritatively and provides the same management experience. ns1/ns2.redxt.us are cluster nodes.
- **Scheduled maintenance**: certificate renewal, GeoIP and blocklist updates, cve updates, backups, update checks, cleanup, and health reporting are coordinated across the cluster.
- **Agent** (`redxt-agent`): serves assigned zones authoritatively, recursion/forwarding, blocklists, and client-group policies over Do53, DoT, and DoQ. DoH is optional and disabled by default. Agents have no management interface and enroll with a scoped agent token; administrators assign zone scope, policies, blocklists, and forwarders from the server; transport listener addresses, ports, and certificates are provisioned on each agent in `agent.yml`.
- **Standards interop**: AXFR/IXFR/NOTIFY (+TSIG, +XoT) and **catalog zones (RFC 9432)** so third-party servers can be secondaries of redxt and vice versa — zone transfer (primary and secondary roles) is in scope for v1, not deferred.
- **CLI** (`redxt-cli`): full management parity, rndc-equivalent operations, the diagnostics suite, and token authentication.
- **Anycast-safe**: any eligible node or agent can answer a query for its assigned data.

#### Public service hosts

Subdomains offered on the instance domain (redxt.us reference):

| Host | Serves |
|---|---|
| apex + `www` | Web UI, landing, login, management API, and DNS-over-HTTPS service |
| `dns` | Canonical encrypted-DNS hostname; certificate identity and DDR/SVCB target for DoT/DoQ |
| `ddns` | Provider update APIs (DuckDNS/DynDNS2/No-IP/FreeDNS-compatible + native JSON) |
| `cve` | cvedex redirector, JSON gateway, and full-text search |
| `data` | Generic data-zones gateway (cvedex is dataset #1; future datasets appear here) |
| `pxe` (optional) | PXE setup guide at `/`; `/pxeboot` and `/pxeboot/*` are in-process aliases, never redirects, for setup and boot delivery |
| `rdap` | RDAP service; WHOIS stays on port 43 and web WHOIS lookup is a UI tool |
| `whoami` | Public JSON diagnostics echo with `client_ip`, HTTP `transport` (`http` or `https`), `ecs: null`, and `resolver_path: null`; DNS-only fields remain null because the endpoint handles HTTP requests, not DNS queries |
| `ns1`/`ns2` | DNS-only hosts; HTTP redirects to apex |
| `*` (wildcard) | Unclaimed → 404/landing; claimed DDNS hostnames are DNS records only (or their parking page if parked) |

Custom domains (PART 36) let orgs serve their DDNS signup, redirector, parking, and data gateways under their own verified domains with automatic certificates; branding follows the spec's white-label rules (cosmetic only). A `gateway`-purpose domain publishes only enabled `org_data_zones` owned by its `org_id`: `GET /{dataset}/{key}` and `GET /data/{dataset}/{key}` read one public key/value entry, while the versioned data search route returns matching key/value entries with pagination. Unknown, disabled, or other-organization datasets and missing keys return 404; responses do not expose owner IDs, source URLs, or source settings.

#### Reserved subdomains

- **Hard-blocked (not admin-removable)**: every service subdomain in the public service host list, all underscore-prefixed labels, `wpad`, `isatap`, `localhost`, and any hostname belonging to the instance itself.
- **Seeded defaults (admin-editable)**: mail/mx/smtp/imap/pop/webmail/email; ftp/ssh/vpn/wg/git; api/admin/root/auth/login/sso/oauth/id/account/accounts; billing/pay/secure/ssl; support/help/docs/blog/status/metrics; proxy/gateway/cdn/static/assets/files/backup; db/mysql/postgres/redis/registry/docker/jenkins/ci; test/dev/staging/demo/beta/internal/corp/portal/app/web/m; abuse/security/postmaster/hostmaster/webmaster/noreply; autoconfig/autodiscover; ntp/time/irc/xmpp/sip/stun/turn/ldap.

#### RDAP & WHOIS

- **RDAP server** (RFC 7480/7481/9082/9083) for hosted zones; classic **WHOIS** responder on port 43 with templated, privacy-aware output.
- RDAP/WHOIS **client** in CLI and UI for external lookups (also powers domain-expiry monitoring).

#### Diagnostics & tooling

In both `redxt-cli` and the web UI: dig/doggo-inspired query tool, deliberately inverted from dig's default — with no type given it queries and displays **every** record type held for the name (not just A), and an optional type argument **filters** the display down to that type; the type argument is **case-insensitive** (`A`/`a`, `AAAA`/`aaaa`, `ANY`/`any`, `TXT`/`txt`, etc. all accepted, normalized before lookup). Output follows the standard `--output {table|json|plain}` convention (default `table`): box-drawn, column-aligned, Dracula-themed colors, NO_COLOR-compliant — one row per record (type/name/TTL/data/DNSSEC status), not dig's raw wire-format dump; `json` gives the same fields machine-readable, `plain` gives bare values for piping. Any transport, `+trace`, DNSSEC chain display; DNSSEC chain-of-trust visualizer with failure pinpointing; propagation checker; zone linting (syntax, delegation, SOA/NS sanity, lame-delegation detection) on import and on demand; dnsperf-style benchmark mode; and a live query stream (WebSocket in UI, `redxt tail` in CLI) with filters.

#### Observability

- **Query logging**: full audit (client, transport, question, answer, rcode, latency, policy hit) with retention policies and org-scoped visibility; the server defaults to 30 days, configurable as `dns.query_log_retention_days` from 1 to 3650 days; per-category channels mirroring BIND's model (queries, xfer-in/out, update, notify, security, dnssec, resolver) with rotation; opt-in dnstap export for SIEM pipelines over a local Unix socket, disabled by default and limited to the DNS queries handled by each node.
- **Metrics**: Prometheus — qps, rcodes, latency histograms, cache hit ratio, per-forwarder health, per-list block counts, cluster/agent state.
- **Dashboard**: Dracula-themed analytics — top clients/domains/blocked, transport mix, DNSSEC outcomes, upstream performance, agent fleet health.
- **Notifications**: multi-channel (email, Slack, Discord, Telegram, webhook, ...) for security events, transfer failures, cert/RRSIG/domain expiry, cluster/agent membership changes, blocklist failures, tunneling alerts.

#### Integration & IaC

- **Terraform provider — first-class deliverable from v1**: full resource coverage (zones, records, templates, keys, policies, DDNS hosts, agents' assignments) through the REST API with org-scoped tokens.
- **Integrated DHCP**: DHCPv4/v6 scopes, reservations, relay settings, boot selection, and leases are managed in redxt; authorized leases create and expire corresponding DNS records under configured update policy. In cluster mode, all eligible responders use the shared database as the lease authority: an atomic scope-row write serializes claims across nodes, while client lease identity and address persist across responder failover. A node may answer only for its exact configured direct assignment or an authenticated relay assignment; a public-IP comparison never grants or selects DHCP scope ownership. Each scope's `client_options` is an object mapping canonical decimal option codes to standard-Base64 strings containing the option's raw wire bytes; duplicate keys and option codes owned by DHCP framing, identifiers, lease state, or relay processing (including DHCPv4 Option 82) are rejected. Configured options are appended to DHCPv4 Offer, ACK and INFORM responses and DHCPv6 Advertise, Request/Renew/Rebind Reply, and Information-request Reply messages.
- **DHCP lease DNS update policy**: each scope has a closed `dns_update_policy` object: `enabled` (boolean, default `false`), `forward_zone_id` (required positive organization-owned primary-zone ID when enabled), `reverse_zone_id` (optional positive organization-owned primary-zone ID), `domain_suffix` (optional absolute DNS suffix, default the forward zone apex), `ttl` (integer 60–86400, default 300), `update_forward` (boolean, default `true`), `update_reverse` (boolean, default `true` when a reverse zone is configured), and `remove_on_release` (boolean, default `true`). Unknown keys and invalid zone ownership or types are rejected. A client FQDN already inside the configured forward zone is used as-is; a single-label client name is appended to `domain_suffix`; names outside the zone are refused. Enabled policy updates only the lease address family's A or AAAA record, the matching PTR when configured, and an RFC 4701 DHCID record. DHCID identity uses the DHCPv6 DUID (type 2), the DUID embedded in a DHCPv4 RFC 4361 client identifier (option 61 type 255; hash only the DUID bytes as type 2), other DHCPv4 client-identifier option data (type 1), or DHCPv4 hardware type plus client hardware address (type 0) when option 61 is absent. Updates require DHCID ownership prerequisites and never replace records owned by another identity or manually created records. Lease state, ownership metadata, and DNS record changes are committed atomically in `users.db`. The update applies RFC 2136 prerequisite semantics in the same transaction: only a matching DHCID permits replacement or deletion, and an unmet prerequisite rolls back the lease and DNS changes. DHCP success replies follow transaction commit. Release, expiry, decline, or address/name change removes only records whose DHCID still matches that lease identity when `remove_on_release` is true. A conflict leaves DNS unchanged and is surfaced as a lease update error. DHCPv4 option 81 and DHCPv6 option 39 response flags reflect the scope policy: `S` is set when the server updates forward A/AAAA records, `O` is set when the server responsibility differs from the client's `S` request, and `N` is set only when the client requests no server updates and the scope performs none. DHCPv6 includes option 39 only when the client sent it and requested it in ORO; Advertise does not apply DNS updates.
- **PXE architecture negotiation**: DHCPv4 RFC 4578 option 93 and DHCPv6 RFC 5970 option 61 preserve the client's ordered architecture preferences. A scope's enabled boot profile is selected only when its architecture and firmware match a recognized client preference: 0 is x86 BIOS, 6 is x86 UEFI, 9 is AMD64 UEFI, 11 is ARM UEFI, and 12 is ARM64 UEFI. A boot profile may omit `boot_selection.path` until assigned to a DHCP scope; assigned profiles require a safe relative file path, and profile writes reject malformed or unsafe configured paths. DHCPv4 Offer/ACK replies set `siaddr` to the explicitly assigned family server address and option 67 to `profiles/{profile_id}/{boot_selection.path}`; DHCPv6 Advertise/Reply carries option 59 as a `tftp://` URL using that same profile-scoped path and the explicitly assigned IPv6 address. TFTP resolves the profile ID, requires an exact path match and an enabled profile, and opens only its published, verified immutable asset. An absent or unsupported architecture, mismatched profile, or unavailable server address does not produce PXE boot data.
- **Integrated PXE/TFTP and HTTP(S) boot**: Server Admins upload or import boot assets into a managed catalog, then authorized network operators select architecture-specific profiles for DHCP scopes. Clients receive read-only TFTP boot files and may fetch large images over HTTP(S). TFTP WRQ is intentionally outside product scope and receives access-violation error code 2 (RFC 1350); only authenticated Server Admin upload or import may add or replace boot assets. A Windows profile keeps `boot_selection.path` as its initial architecture-matched, Admin-managed iPXE firmware binary and may set `boot_selection.windows_iso_asset_id` to a separate published `.iso` catalog asset. DHCPv4 option 77 (RFC 3004) and DHCPv6 option 15 (RFC 8415) identify the iPXE second-stage User Class (`iPXE`); the server supplies the profile-specific `/pxeboot/{profile_id}/windows.ipxe` URL in the DHCP boot filename or bootfile URL. The generated script HTTP-SAN boots `/pxeboot/{profile_id}/windows.iso`. Both HTTP routes enforce the profile's existing access CIDRs, published asset state, and read-only delivery. The HTTP origin is resolved without a request using AI.md PART 8 URL rules; when no origin resolves, DHCP does not advertise the Windows script. The ISO remains byte-for-byte unchanged.
- **PXE catalog ownership and storage**: instance-wide asset metadata and append-only asset audit events live in `server.db`; immutable content objects live beneath `{data_dir}/boot/assets/` under opaque generated keys. Organization-owned boot profiles live in `users.db` and reference published instance assets by logical ID because the databases cannot enforce cross-file foreign keys. A profile identifies its architecture and firmware match, boot selection, and HTTP(S) access policy: `{}` permits all HTTP(S) sources, `{"cidrs":[...]}` permits only the listed source addresses/prefixes, and `{"cidrs":[]}` denies HTTP(S) delivery. This policy is independent of the TFTP source allowlist. API and public responses expose names, provenance host, size, checksum, and state, never storage keys or complete import URLs. Asset deletion is refused while an organization profile references it. In cluster mode, each node reconciles published immutable object revisions from HTTPS cluster peers, verifies the shared metadata size and SHA-256 before atomic local publication, and completes the initial object sync before its PXE listeners become ready. Every delivery checks the shared published state, so revocation takes effect immediately even while stale local copies await cleanup.
- **PXE upload and import limits**: `server.pxe.max_upload_bytes` is configurable in the Server Admin boot-assets settings and defaults to `8GB`; it bounds direct uploads. HTTP(S) imports require an operator-supplied `max_size` and are additionally bounded by 90% of currently available free space on `{data_dir}`'s filesystem, reserving the other 10% of free space.
- **Webhooks out**: zone/record changes and security events. Policy-hit events are emitted only when an HTTP request is rejected by a configured server policy; DNS queries never trigger policy-hit webhooks, and event summaries contain no client address, request URL or DNS query name.
- **Git zone sync**: push-on-change with per-org remotes and credentials.
- **Backup/restore**: scheduled encrypted snapshots to local path or S3-compatible storage; one-command restore.
- **GeoIP**: always active; location-aware records and analytics use available data, and missing, stale, or failed lookups fail open. Country and content restrictions remain empty unless an operator configures them.

### Roles & permissions

redxt enables **PART 34 (Multi-User)** and **PART 35 (Organizations)** as defined in AI.md. **Registration mode default: `invite`**; instance admins may switch to `open`, `admin_only`, or `disabled` per spec. **PART 36 (Custom Domains)** and spec white-labeling (cosmetic-only branding) are enabled.

Every zone, policy, key, and DDNS host belongs to an organization; every user gets a personal org and may belong to shared orgs. Isolation is enforced server-side. Account mechanics (registration, invites, MFA, admin powers and limits, token formats) follow PARTs 17/34/35 — IDEA.md defines only the DNS-specific semantics:

| Org role | DNS-specific permissions |
|---|---|
| **Owner** | Everything in the org: zones, records, TSIG keys, tokens, DDNS hosts, policies, templates, git sync settings, custom domains; transfer/delete org |
| **Admin** | Manage zones, records, keys, tokens, DDNS hosts, org policies; manage members below admin; no org deletion/transfer |
| **Editor** | Create/edit records, DDNS hosts, and scheduled changes in assigned zones; no key export, no member or zone-lifecycle management |
| **Viewer** | Read-only zones, records, and org-scoped analytics |

| Credential | Scope |
|---|---|
| **API token** (spec PART 11/14 formats) | Scoped to one org or narrower (one zone, one capability — `records:write`, `acme-challenge`, `metrics:read`, `dhcp:leases:read`); never exceeds the issuer's role; consumed by UI, CLI, agents, and the Terraform provider |
| **TSIG key** | Belongs to an org; per-key per-zone grants (update, transfer, notify) with BIND `update-policy` grant semantics; ACME-scoped keys restricted to `_acme-challenge` names |
| **GSS-TSIG identity** (RFC 3645) | Maps an AD machine/service identity to scoped update grants, for secure dynamic updates from domain-joined Windows clients |
| **SIG(0) identity** (RFC 2931) | Registers a public KEY RR to a signer name and scoped update grants; private signing keys remain with clients |
| **DDNS host token** | Belongs to a user within an org; updates only its own host(s) |
| **Agent token** (an `adm_`, `usr_`, or `org_` token with database scope `agent`) | Data-plane enrollment only; no management authority |

Instance admins, cluster nodes, and anonymous resolver clients have the distinct permissions and access boundaries described below and in AI.md PARTs 17 and 10.

### Data model & sensitivity

| Data | Sensitivity | Notes |
|---|---|---|
| DNSSEC private keys (KSK/ZSK/CSK) | **Critical** | Encrypted at rest; exportable only by org owners/instance admin; included only in encrypted backups |
| TSIG secrets, API/DDNS/agent tokens, GSS-TSIG material | **Critical** | Hashed where verification-only suffices, encrypted where the secret is needed; revocable; never logged |
| User credentials / MFA secrets | **Critical** | Passwords are one-way protected; MFA secrets are encrypted at rest. |
| Query logs | **High (PII)** | Client IP + names reveal behavior; retention policies, IP-truncation anonymization, purge on demand; org members see analytics only for their org's zones; instance-wide logs are instance-admin only |
| Git sync credentials (deploy keys/tokens) | **High** | Encrypted at rest; push-only scope recommended in docs |
| Zone data & records | Medium | Public by DNS nature; enumeration still resisted (NSEC3, ACL'd transfers) |
| Config, ACLs, policies, templates, blocklist subscriptions | Medium | Versioned with diff/rollback; append-only changelog |
| Admin allowlist entries | Medium | YAML entries remain in server configuration; API/UI entries live in server.db with the administrator and creation time so source metadata survives restarts |
| Metrics | Low | Aggregated; no per-client identifiers in Prometheus output by default |
| DHCP leases and client identifiers | **High (PII/network inventory)** | Scoped to the network/org; retention follows lease lifecycle and configured audit policy |
| DHCP scopes, reservations, and PXE/TFTP boot assets | Medium to High | Managed by authorized Server Admins and network operators; image provenance, checksum, access, replacement, and deletion history are audited |

### Trust boundaries & external services

All external dependencies are optional, fail safe, and have stated trust assumptions:

| External | Trust assumption | Failure mode |
|---|---|---|
| Upstream forwarders (built-in catalog + custom) | Untrusted for integrity unless DNSSEC-validated; trusted only to answer | Health probes demote; rollover to the user's secondary; serve-stale; if both down, fall back to full recursion |
| Root/authoritative internet DNS (recursion) | Untrusted; DNSSEC validation enforces integrity | SERVFAIL with RFC 8914 extended error on validation failure |
| Blocklist/RPZ feed URLs | **Untrusted input**: defensive parsing, size caps, checksums where offered; a feed can only block/rewrite within its declared policy scope, never add authoritative data | Keep last good list + notify; skip and report malformed entries |
| Data-zone sources (signed release feeds, e.g. cvedex) | Trusted only when release signature/checksum verifies | Keep last good dataset; alert |
| Tor daemon / network | Transport for `.onion`/`.exit` only (RFC 7686); DNSSEC validation auto-excepted for these zones | Tor down → NXDOMAIN/SERVFAIL for onion only |
| Outbound proxy (SOCKS5/HTTP; Tor is a special case) | Transport only; admin-configured | Proxy down → per-policy: fail closed (privacy) or fall back direct (availability), admin's choice |
| ACME CA | Cert issuance only | Renewal failure → notify + self-signed fallback; never blocks DNS |
| SAML 2.0 Service Provider | `github.com/russellhaering/gosaml2` v0.12.0, maintained pure-Go origin: `https://github.com/russellhaering/gosaml2` | Selected as the maintained SAML SP alternative to upstream `crewjam/saml`, which AI.md PART 5 identifies as affected by GO-2026-6909 with no fixed upstream release; the required project `govulncheck` gate remains authoritative before shipping |
| Git remotes (zone synchronization) | Push-only escrow target; remote treated as untrusted storage | Push failure → retry + notify; local history remains authoritative |
| RDAP registries (domain-expiry monitoring) | Informational only | Lookup failure → monitoring gap notification, no serving impact |
| S3-compatible backup targets | Untrusted storage; client-side encryption before upload | Backup failure → notify; serving unaffected |
| Webhooks/notification channels | Receive-only sinks | Retry with backoff, then log |
| DHCP clients and relay agents | Untrusted network peers; relay identity and client messages are validated and rate-limited | Invalid, unauthorized, or exhausted requests fail without creating DNS records or exposing other scopes |
| RFC 2136 DNS UPDATE clients | Untrusted until authenticated and authorized by TSIG/GSS-TSIG update policy | Invalid credentials, failed prerequisites, or out-of-scope updates are rejected and audited |
| TFTP and HTTP(S) boot clients | Untrusted network peers; TFTP requests are source-filtered by the Server Admin CIDR allowlist and both transports are restricted to published boot assets | Clients cannot upload, enumerate private assets, escape asset roots, or modify images; the TFTP allowlist does not govern HTTP(S) boot downloads; unavailable boot delivery does not alter DNS/DHCP state |
| Imported boot media URLs | Untrusted operator-supplied destinations and content | Imports are size-bounded, validated against SSRF and unsafe redirect targets, and can be checked against operator-supplied digests before publication |
| AD/Kerberos infrastructure (GSS-TSIG) | Trusted only for the identities it asserts on update messages | KDC unreachable → GSS-TSIG updates fail closed; everything else unaffected |
| GeoIP data | Informational, always-on enrichment | Missing or stale → location-dependent policy fails open and the matching health check reports degraded |
| Peer cluster nodes / agents | Authenticated members with scoped data access | Membership or quorum failures stop management writes; query serving continues where local data is available |
| Terraform provider | A privileged API client; trusts redxt's API, authenticated by scoped org tokens | API errors surface as Terraform failures; no special server-side trust |

Inbound DNS queries, DNS UPDATE messages, provider-API calls, encrypted-transport connections, and transfer requests are all **untrusted** and are subject to authorization, validation, and rate limits. The management plane trusts only authenticated sessions and tokens.

### Threat model & abuse cases

**Primary assets**: DNSSEC private keys; TSIG/API/DDNS/agent secrets; zone integrity (the answers users receive); DHCP lease and network inventory data; configured TFTP boot files; query-log privacy; service availability; and the host's reputation (not becoming abuse infrastructure on a public instance like redxt.us).

**Attacker goals**: poison or forge answers, use the server for DDoS reflection, enumerate or steal zones, hijack dynamic hosts, cross org boundaries, exfiltrate query logs, take over the management plane, tunnel data through the resolver, or abuse self-service DDNS/redirects for phishing and C2.

| Threat / abuse case | Defense |
|---|---|
| Cache poisoning / off-path spoofing | Source-port + QID randomization, DNS cookies (RFC 7873), 0x20 encoding, DNSSEC validation on by default, QNAME minimization |
| Open-resolver amplification/reflection | **Recursion restricted to trusted ACLs (RFC 1918 + configured) by default** — opening it is an explicit admin act past a warning; RRL on authoritative answers; minimal ANY (RFC 8482); UDP size limits; per-IP/subnet throttles |
| Zone enumeration / theft | NSEC3, transfers refused without TSIG/ACL grant, transfer attempts logged + alertable |
| Forged dynamic updates | RFC 2136 updates require an authenticated TSIG, GSS-TSIG, or SIG(0) identity with per-key/per-identity update-policy scoping; update forwarding only to the primary over authenticated channels |
| DDNS provider abuse (phishing hosts, C2, squatting) | Registration mode (invite default), per-user quotas, two-tier reserved-name lists, token revocation, stale-host expiry, per-host audit history, suspend host/user admin workflow |
| Redirect/parking abuse (open-redirect phishing) | Redirects/parking only for names the deployment is authoritative for; per-rule audit; configurable deny-listed target patterns |
| Cross-tenant access / privilege escalation between orgs | Server-side org isolation on every path (zones, records, keys, logs, analytics, git sync, custom domains); tokens capped at issuer's role; IDOR-resistant addressing; membership changes audited |
| Zone squatting between orgs | Zone uniqueness instance-wide; **TXT-challenge domain-ownership verification before activation, on by default**; instance-admin arbitration tooling |
| DNS tunneling / exfiltration through the resolver | Rule-based detection (label entropy, query length, NXDOMAIN floods, unique-subdomain rate) with alerting and optional per-client throttle actions; no ML |
| Malicious blocklist/RPZ feed | Scope-capped feeds, size limits, parse hardening (see Trust boundaries) |
| Credential stuffing / brute force | Per spec: Argon2id, rate-limited login, lockout, optional MFA, auth audit events |
| Token/key theft | Least-privilege scopes, rotation/revocation everywhere, secrets never logged, `_acme-challenge`-only ACME keys |
| Query-log exfiltration / privacy | Local-only logs, retention + anonymization, role-gated org scoping, encrypted backups; outbound ECS off by default |
| Rogue cluster join / agent impersonation | Spec PART 10/33/34 join flow, token types, heartbeat revocation, removed-node cleanup rules |
| Cache snooping | Cache answered only for clients allowed recursion |
| DNS client credential spoofing or theft | DoH credentials are accepted only as Bearer tokens and stored as SHA-256 digests; DoT identity is matched to an explicitly registered client-certificate SHA-256 fingerprint; presented invalid credentials fail closed and credential changes are audited |
| Resource exhaustion | Per-zone/global limits, streaming zone parsing, bounded cache, transfer backpressure, registration rate limits per spec |
| DHCP lease exhaustion or rogue offers | Authenticated operator control of scopes and reservations, client/relay validation, allocation rate limits, audit history, and coordinated cluster lease state |
| TFTP path traversal or unauthorized boot-media access | TFTP is read-only, applies the configured source CIDR allowlist, and serves only assets published to the requesting network/profile; path traversal, directory listing, and cross-scope retrieval are rejected and audited |
| Malicious, oversized, or corrupted boot images | Imports are bounded, validated, checksum-verifiable, replaceable/revocable, and served only to explicitly authorized boot profiles |
| RFC 2136 update abuse | Complete RFC 2136 parsing is paired with TSIG/GSS-TSIG authentication, narrowly scoped update policy, prerequisites, rate limits, and audit history |
| DHCP/TFTP failover split-brain | Cluster membership and lease ownership prevent competing nodes from assigning the same address or serving stale boot configuration |
| SSRF via admin-supplied URLs (feeds, webhooks, git remotes, backups) | Outbound restricted to admin-entered destinations, no redirects into link-local/metadata ranges, scheme allowlist |

**Explicit non-goal threats**: a fully compromised host OS, malicious instance admins, and registrar/registry-level hijacks (CDS/CDNSKEY tooling and expiry monitoring reduce exposure; the registrar relationship belongs to the operator).

### Security decisions & exceptions

1. **Plaintext Do53 stays enabled** — protocol requirement; DoT/DoH/DoQ (and DNSCrypt) are on by default and advertised via DDR/SVCB so capable clients upgrade.
2. **HMAC-MD5 TSIG accepted** — legacy interop for imported BIND deployments; flagged deprecated, excluded from key generation; default HMAC-SHA512.
3. **GSS-TSIG supported** — accepts Kerberos-authenticated updates from AD environments; fails closed when the KDC is unreachable.
4. **DNSCrypt supported** — legacy encrypted transport kept for dnscrypt-proxy ecosystems, as listener and upstream transport; DoT/DoH/DoQ remain the recommended path.
5. **Operator may open recursion to `any`** — supported (intentional public resolvers) behind an explicit warning; RRL and throttles remain active.
6. **Registration default is `invite`** — instance admin may open or close it per spec PART 34; compensating controls (quotas, reserved names, verification, abuse tooling) apply in all modes.
7. **Agents are data-plane only** — no management listener; **agent DoH is off by default**, and when enabled the listener handles DNS queries only (no management UI or API).
8. **DNSSEC validation exceptions** — `onion`/`exit` auto-excepted (RFC 7686); admin-added negative trust anchors are explicit, time-limited, audited, visible, and rechecked for automatic recovery (RFC 7646).
9. **Built-in ACME client makes outbound CA connections** — only for the server's own certificates; can be disabled in favor of supplied certs.
10. **Admin-configured remote fetches** (feeds, data zones, GeoIP, git, backups) are core functionality, governed by the SSRF restrictions above.
11. **Cluster writes require quorum** per spec — management-plane availability is sacrificed in minority partitions; query serving continues.
12. **Query path is stateless per node** — no node-pinned query state, so cluster nodes and agents are anycast-safe by design.
13. **DNSSEC is required, not optional** — every domain a user/org adds is signed by default (RFC 4033–4035); this is a stronger stance than "supported," reflecting that an RFC-noncompliant DNS response or an unauthenticated dynamic update is treated as a security bug, not a missing feature.
14. **BIND configuration and zone files are interoperability formats** — operators may import, export, and synchronize them with managed DNS settings and zone data; conflicting changes are surfaced for review.

### Agent

- **Purpose**: `redxt-agent` is a lightweight, server-managed network service node that does not require the full `redxt` server. It can serve assigned secondary authoritative DNS zones and policies over Do53, DoT, and DoQ; DoH is optional and disabled by default. It can also relay DHCPv4 and DHCPv6 traffic for assigned networks to the primary server. Machine metrics are supplementary and do not require permanent root privileges.
- **Privileges**: `agent_privileges: service-user`. The agent may start elevated to prepare protected paths and bind privileged DNS and DHCP sockets, then drops to `{internal_name}:{internal_name}` before opening its database or serving requests. It never remains root for machine metrics alone.
- **Placement and topology**: service agent. It may run directly on a host or in a container, following the server's container and listener requirements. It is not a cluster node: it never joins the shared server database or cluster membership and receives no server application secrets. Full server nodes share cluster state; agents provide scoped network services and may follow the server cluster for control-plane failover.
- **DNS service**: an agent serves only zones and policies assigned by its owning server. The Do53 UDP/TCP listener uses `agent.yml` keys `dns.enabled`, `dns.address`, and `dns.port`, defaulting to `true`, `[::]`, and `53`; `DNS_PORT` overrides the port. Optional DoT uses `dns.dot.enabled`, `dns.dot.address`, and `dns.dot.port` (default `false`, `[::]`, `853`); optional DoQ uses the corresponding `dns.doq.*` keys with the same defaults and UDP transport. Either encrypted listener requires `dns.tls.cert_file` and `dns.tls.key_file`; relative paths resolve from the agent config directory and the private key must be owner-only. DoT requires TLS 1.2 or later and ALPN `dot`; DoQ requires TLS 1.3 and ALPN `doq`. All enabled privileged sockets are bound before the agent drops privileges. Secondary-zone synchronization uses DNS NOTIFY and authenticated AXFR/IXFR under the zone's configured transfer policy. Zone ownership, transfer credentials, and updates remain controlled by the server; the agent cannot create or edit zones.
- **Local health listener**: to meet AI.md PART 33, a listening agent serves only public-safe `GET`/`HEAD /healthz` and `GET`/`HEAD /api/{api_version}/healthz` responses. The HTTP listener uses `agent.yml` keys `http.address` and `http.port`, defaulting to `[::]` and `80`; there is no CLI or environment override because `PORT` is reserved for agent server discovery. Its socket is bound before the agent drops privileges. The health response reports the local database, assigned DNS zones, Do53 listener, and active DHCP relay state; this listener adds no management UI or management routes.
- **DHCP relay and direct bindings**: an agent relays only DHCPv4/v6 scopes explicitly assigned by its owning server, bound to the configured site and local interface. Each scope's `relay.assignments` is an array of closed objects with exactly `agent_id`, `site_id`, and `interface_name`; `site_id` is an operator-defined stable identity for the actual network, and `interface_name` must name an interface on that agent. An assignment is valid only when the agent and scope share the same owner (organization agent with that organization's scope, or user agent with that user's personal-organization scope). The scope's canonical `subnet` is the client CIDR contributed by that assignment. Multiple assignments may carry identical CIDRs when site or interface identity differs; CIDR equality never joins or merges network identity. Each relayed packet carries its exact authorized scope ID together with agent, site, and interface identity, so multiple scopes on one interface and reused prefixes remain distinguishable at the primary. Relay configuration is delivered as a closed-schema signed declarative instruction; the agent does not allocate leases or become an independent DHCP authority. Before dropping privileges, the agent binds local UDP/67 and UDP/547 sockets. It resolves the currently selected `server.primary` URL host separately for IPv4 and IPv6 and relays to that host on the corresponding standard server port; relay assignments activate only when the matching local socket and primary address are available.

  Direct primary-server handling is also explicit. Each scope's `server_assignments` is an array of closed objects with exactly `node_id`, `site_id`, `interface_name`, and `server_address`. `node_id` is the stable configured cluster node ID, `site_id` is the operator-defined identity of the actual client network, and `interface_name` must exist on that server node. `server_address` must be a canonical, usable unicast address inside the scope subnet and assigned to that interface; it is used as the DHCPv4 Server Identifier and as the PXE TFTP server address for that family. DHCPv6 retains the configured server DUID. A direct request is accepted only when the local node ID, receiving interface, destination address, and scope assignment all match. For direct DHCPv4, source `0.0.0.0` is allowed before address assignment; every other source address must be inside the selected scope subnet, while off-subnet clients use the explicitly assigned DHCP relay. A scope cannot be selected by subnet-prefix similarity, public-address comparison, or an inferred route. These bindings allow identical client CIDRs at separate sites without merging their scope or lease identity. For relayed scopes, `dhcpv4.advertise_address` and `dhcpv6.advertise_address` provide the primary's explicitly assigned family addresses for relay replies and PXE/TFTP options; they are never inferred from public-IP reporting, interface enumeration, CIDR equality, or wildcard listener binds. DHCPv4 relay replies are dropped when `dhcpv4.advertise_address` is unset or invalid. Clients retrieve boot files from the primary's read-only TFTP service.
- **Address reporting and TFTP policy**: the agent reports every assigned non-loopback IPv4/IPv6 interface address and discovers its public IPv4/IPv6 addresses using the ordered public-IP fallback services (`ifcfg.us`, `ifconfig.co`, `ifconfig.me`, `api.ipify.org`, `icanhazip.com`, `checkip.amazonaws.com`, then `ipconfig.me`), refreshing on startup and every 12 hours. The server records the authenticated heartbeat's observed source IP separately as the agent's egress address; the server's own public addresses use the same discovery behavior. Server Admin and owning Regular User agent detail pages expose the server's public addresses and the agent's reported interface/public addresses separately from the observed egress address. When both sides report a public address for the same family and those addresses differ, the detail page flags that the nodes are less likely to share a subnet; this is a topology hint, never proof that their local interfaces do or do not share a subnet or link. The server validates and canonicalizes these reports and the CIDRs of DHCP client networks assigned to active relay agents, keeping each source and site/interface association separate from operator-configured TFTP CIDRs. The effective TFTP source policy includes agent interface addresses, observed agent egress addresses, and assigned client-network CIDRs for active relay agents; revocation or stale/offline status removes those contributions. Identical client CIDRs remain distinct by agent/site assignment. This derived policy applies to TFTP only and never changes HTTP(S) boot-download access.
- **Signed instruction types**: the closed project-specific instruction catalogue consists of `dns.zone_assignment` and `dhcp.relay`. `dns.zone_assignment` has exactly one `assignments` array (maximum 256 entries, maximum body size 64 KiB); each entry has exactly `zone_id` (positive integer), canonical absolute `zone_name`, `primaries` (1–16 transfer endpoints), `refresh_seconds`, `retry_seconds`, `expire_seconds`, and `transfer_key` (`name`, `algorithm`, `secret`). `secret` is an X25519/HKDF-SHA256/AES-256-GCM envelope with exactly `ephemeral_public_key`, `nonce`, and `ciphertext`; its authenticated context is the agent ID, zone ID, and canonical zone name separated by NUL bytes. Agents generate and persist their X25519 private key in owner-only `agent.yml`, and send the canonical base64url public key during registration or heartbeat; the server stores only that public key. The encrypted TSIG secret is decrypted only in agent memory and never appears in the queued instruction plaintext. An empty array removes all zone assignments. `dhcp.relay` has exactly one `assignments` array (maximum 256 entries, maximum body size 64 KiB); each entry has exactly `scope_id` (positive integer), `family` (`ipv4` or `ipv6`), canonical masked `subnet` CIDR, `site_id`, and `interface_name`. An empty array removes all relay assignments. Duplicate scope/site/interface identities are rejected while identical CIDRs with distinct site/interface identity remain separate. Neither type accepts scripts, shell commands, arbitrary paths, or generic jobs. The built-in `key_rollover` and `key_revoke` instructions remain governed by AI.md PART 33.
- **Management surface**: the agent binary has no management UI or management API. Server Admins, Regular Users, and organization members manage their scoped agents through the server's REST API; an agent token is limited to its own registration, heartbeat, report, signed-policy polling, and binary download. A Regular User's agents are personal resources; DNS zone, policy, DHCP scope, and relay assignments are validated against that user's personal organization.

---

### API routes

Native management routes use the versioned REST API. Organization routes require a session or token scoped to that organization; the service enforces the role permissions above. Responses contain the requested resource or a collection of resources, and errors use the shared API error format. DNS-over-HTTPS, RDAP, WHOIS, and compatibility routes retain their protocol-defined paths and authentication.

| Method | Path | Authentication; purpose; request and response |
|---|---|---|
| GET | `/api/{api_version}/users/domains` | Authenticated user; list only personal domains; accepts `page` and `limit` (default and maximum 250), returns domains with the standard pagination object. |
| POST | `/api/{api_version}/users/domains` | Authenticated user; claim a personal domain; accepts `domain`, returns a pending claim and DNS verification/routing instructions. |
| GET | `/api/{api_version}/users/domains/{domain}` | Owning user; read domain details and status. |
| DELETE | `/api/{api_version}/users/domains/{domain}` | Owning user; release the domain and return a removal result. |
| POST | `/api/{api_version}/users/domains/{domain}/verify` | Owning user; trigger TXT ownership verification and return the updated domain. |
| GET | `/api/{api_version}/users/domains/{domain}/dns` | Owning user; read TXT verification and routing instructions. |
| GET | `/api/{api_version}/users/domains/{domain}/ssl` | Owning user; read certificate status without credentials or private keys. |
| POST | `/api/{api_version}/users/domains/{domain}/ssl` | Owning user; configure ACME challenge and optional DNS provider credentials; returns certificate status. |
| POST | `/api/{api_version}/users/domains/{domain}/ssl/renew` | Owning user; force renewal of an enabled certificate; returns certificate status. |
| GET | `/api/{api_version}/users/security/sessions` | Signed-in user; list only the caller's active sessions with the standard `page`/`limit` pagination and exact session view fields. |
| DELETE | `/api/{api_version}/users/security/sessions/{session_id}` | Signed-in user; revoke one of the caller's sessions by its opaque row identifier. |
| GET | `/api/{api_version}/orgs/{slug}/domains` | Organization Owner/Admin; list only that organization's domains; accepts `page` and `limit` (default and maximum 250), returns domains with the standard pagination object. |
| POST | `/api/{api_version}/orgs/{slug}/domains` | Organization Owner/Admin; claim a domain; accepts the user-domain create request and returns a pending claim with DNS instructions. |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Organization Owner/Admin; read a domain owned by that organization. |
| PATCH | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Organization Owner/Admin; change the domain's serving purpose; accepts `purpose` and returns the updated purpose. |
| DELETE | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Organization Owner/Admin; release that organization's domain and return a removal result. |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain}/verify` | Organization Owner/Admin; trigger TXT ownership verification and return the updated domain. |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain}/dns` | Organization Owner/Admin; read TXT verification and routing instructions. |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl` | Organization Owner/Admin; read certificate status without credentials or private keys. |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl` | Organization Owner/Admin; configure ACME challenge and optional DNS provider credentials; returns certificate status. |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl/renew` | Organization Owner/Admin; force renewal of an enabled certificate; returns certificate status. |
| GET | `/api/{api_version}/server/{admin_path}/users` | Global Server Admin; list regular users with standard `page`/`limit` pagination; masks unverified or private email metadata. |
| GET | `/api/{api_version}/server/{admin_path}/domains` | Global Server Admin; list all domains with standard `page`/`limit` pagination and safe metadata. |
| GET | `/api/{api_version}/server/{admin_path}/domains/{domain}` | Global Server Admin; read safe domain details and recent audit history. |
| DELETE | `/api/{api_version}/server/{admin_path}/domains/{domain}` | Global Server Admin; force-delete after exact typed-name confirmation; retain the audit snapshot. |
| POST | `/api/{api_version}/server/{admin_path}/domains/{domain}/suspend` | Global Server Admin; suspend a domain; accepts an optional reason and returns the action result. |
| POST | `/api/{api_version}/server/{admin_path}/domains/{domain}/unsuspend` | Global Server Admin; restore a verified domain and return the action result. |
| POST | `/api/{api_version}/server/{admin_path}/domains/{domain}/ssl/renew` | Global Server Admin; force certificate renewal and return safe domain metadata. |
| GET | `/api/{api_version}/orgs/{slug}/security/sessions` | Org Owner/Admin; list active member sessions with `page`/`limit` (default 25, maximum 100) and the standard `{page, limit, total, pages}` pagination object. |
| DELETE | `/api/{api_version}/orgs/{slug}/security/sessions/{session_id}` | Org Owner/Admin; revoke a member session; an Admin cannot revoke the owner's session. |
| GET | `/api/{api_version}/orgs/{slug}/zones` | Org member; list zone summaries with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/zones` | Org Admin/Owner; create a zone; accepts zone name and role settings, including `primaries` (one or more hostname, IP, or `host:port` master endpoints for secondary zones; default port 53) and `also_notify` (additional primary-zone NOTIFY endpoints), plus optional `template_id` and `variables` (a map of declared template variable names to values), applies the org-owned template's records using supplied values or declared defaults, and returns the new zone and ownership challenge. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Org member; read a zone; returns zone details. |
| PATCH | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Org Admin/Owner; update zone settings, including `primaries` and `also_notify`; a secondary zone must retain at least one valid master endpoint; returns the updated zone. |
| DELETE | `/api/{api_version}/orgs/{slug}/zones/{zone_id}` | Org Admin/Owner; delete a zone; returns a deletion result. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/verification` | Org Admin/Owner; verify the one-time `_verify.<zone>` TXT ownership challenge and activate the zone. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/export` | Org member; export a zone; accepts a BIND, JSON, or CSV format, returns a downloadable file. |
| POST | `/api/{api_version}/orgs/{slug}/zones/import` | Org Admin/Owner; import zone data; accepts a BIND master file or supported provider export, returns an import report and created or updated zone. |
| POST | `/api/{api_version}/orgs/{slug}/zone-migrations/preview` | Org member with `zones:manage`; parse a supplied named.conf and return mapped declarations plus unmapped findings without reading server files or creating zones. |
| POST | `/api/{api_version}/orgs/{slug}/zone-migrations/axfr-preview` | Org member with `zones:manage`; AXFR one named zone from a validated `endpoint`, optionally authenticated with request-only TSIG fields, and return the validated BIND master file and record summary; private RFC 1918/ULA targets require the operator's default-off `dns.migration.allow_private_targets` setting. |
| POST | `/api/{api_version}/orgs/{slug}/zone-migrations/live-preview` | Org member with `zones:manage`; analyze supplied `named.conf` and attempt a bounded AXFR for every explicitly typed zone; primary zones use the supplied server endpoint, secondary zones try their configured masters in order until one transfer succeeds and retain role, primaries, and aligned TSIG key names in the report; matched inline TSIG secrets remain in memory for the request and are never stored or returned, includes are never read from server files, and no zones or keys are created. |
| POST | `/api/{api_version}/orgs/{slug}/zone-migrations/apply` | Org member with `zones:manage`; explicitly run the live migration against supplied `named.conf`; perform bounded AXFRs and create only zones and referenced TSIG keys whose settings can be recreated safely, never overwrite existing zones or keys, report unsupported mappings per zone, and return one-time TXT ownership challenges for imported zones. Request TSIG secrets are never stored or returned. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records` | Org member; list record summaries in one zone with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records` | Org Editor/Admin/Owner; create a record; accepts record owner, type, TTL, and data, returns the record. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Org member; read a record; returns record details. |
| PATCH | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Org Editor/Admin/Owner; update a record; accepts changed record fields, returns the record. |
| DELETE | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Org Admin/Owner; delete a record; returns a deletion result. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/history` | Org member; list zone versions and change summaries with standard `page`/`limit` pagination. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/history/{version_id}` | Org member; read a historical zone version; returns the version's zone data and diff. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/history/{version_id}/restore` | Org Admin/Owner; restore a zone version; returns the restored current zone. |
| GET | `/api/{api_version}/orgs/{slug}/keys/tsig` | Org member with key-read scope; list public TSIG key metadata with standard `page`/`limit` pagination; never returns secret material. |
| POST | `/api/{api_version}/orgs/{slug}/keys/tsig` | Org Admin/Owner; create a TSIG key; accepts name, algorithm, and grants, returns key metadata and the secret once. |
| GET | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Org member with key-read scope; read TSIG key metadata; returns grants and status, never secret material. |
| PATCH | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Org Admin/Owner; change TSIG grants or lifecycle; returns updated key metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/keys/tsig/{key_id}` | Org Admin/Owner; revoke a TSIG key; returns a revocation result. |
| GET | `/api/{api_version}/orgs/{slug}/keys/gss-tsig` | Org member with key-read scope; list Kerberos identities and update grants with standard `page`/`limit` pagination; never returns Kerberos credentials. |
| POST | `/api/{api_version}/orgs/{slug}/keys/gss-tsig` | Org Admin/Owner; map a Kerberos principal and realm to update-only zone grants; returns identity metadata. |
| GET | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Org member with key-read scope; read one identity and its update grants. |
| PATCH | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Org Admin/Owner; change realm, update grants, or enabled state; returns updated metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/keys/gss-tsig/{identity_id}` | Org Admin/Owner; disable an identity while retaining its audit history; returns a revocation result. |
| GET | `/api/{api_version}/orgs/{slug}/keys/sig0` | Org member with key-read scope; list registered public KEY RRs and update grants with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/keys/sig0` | Org Admin/Owner; register a public KEY RR, update-only grants, and optional expiry. |
| GET | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Org member with key-read scope; read one registered KEY RR and its grants. |
| PATCH | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Org Admin/Owner; change the public KEY RR, update grants, expiry, or enabled state. |
| DELETE | `/api/{api_version}/orgs/{slug}/keys/sig0/{identity_id}` | Org Admin/Owner; disable an identity while retaining its audit history; returns a revocation result. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec` | Org member; read DNSSEC status and public signing material; returns status and public DNSKEY/DS data. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys` | Org Admin/Owner; generate or rotate signing keys; accepts key role and algorithm, returns public key metadata. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/rollovers` | Org Admin/Owner; schedule a signing-key rollover; accepts rollover parameters, returns rollover status. |
| GET | `/api/{api_version}/orgs/{slug}/policies` | Org member; list DNS policy summaries with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/policies` | Org Admin/Owner; create a DNS policy; accepts policy rules and scope, returns the policy. |
| GET | `/api/{api_version}/orgs/{slug}/policies/{policy_id}` | Org member; read a DNS policy; returns policy details. |
| PATCH | `/api/{api_version}/orgs/{slug}/policies/{policy_id}` | Org Admin/Owner; update a DNS policy; accepts changed fields, returns the policy. |
| DELETE | `/api/{api_version}/orgs/{slug}/policies/{policy_id}` | Org Admin/Owner; delete a DNS policy; returns a deletion result. |
| GET | `/api/{api_version}/orgs/{slug}/dhcp/scopes` | Org member; list authorized DHCPv4/v6 scopes and status; returns paginated summaries. |
| POST | `/api/{api_version}/orgs/{slug}/dhcp/scopes` | Org Admin/Owner; create a scope; accepts family, subnet/pool, explicit `server_assignments`, explicit `relay.assignments`, client options, DNS-update policy, and optional boot-profile settings. |
| GET | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Org member; read a scope and its effective client and boot options. |
| PATCH | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Org Admin/Owner; change pool, direct server assignments, relay assignments, options, DNS-update, or boot-profile settings. |
| DELETE | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` | Org Admin/Owner; disable and remove a scope subject to active-lease safeguards. |
| GET | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations` | Org member; list reservations with client match criteria and reserved addresses using standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations` | Org Admin/Owner; create a reservation from a validated client identifier, address, and optional settings. |
| PATCH | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}` | Org Admin/Owner; update a reservation. |
| DELETE | `/api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}/reservations/{reservation_id}` | Org Admin/Owner; remove a reservation. |
| GET | `/api/{api_version}/orgs/{slug}/dhcp/leases` | Org member with lease-read scope; bearer tokens must be narrowed to `dhcp:leases:read`; list only that organization's leases with bounded filters and pagination. |
| POST | `/api/{api_version}/orgs/{slug}/dhcp/leases/{lease_id}/release` | Org Admin/Owner; release a lease and apply configured DNS cleanup behavior. |
| GET | `/api/{api_version}/orgs/{slug}/boot-profiles` | Org member; list boot profiles available to the organization with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/boot-profiles` | Org Admin/Owner; create a profile from instance-published assets; accepts architecture/firmware matches and boot selections. |
| GET | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Org member; read an authorized boot profile. |
| PATCH | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Org Admin/Owner; update profile selections and scope. |
| DELETE | `/api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` | Org Admin/Owner; remove an unused profile. |
| GET | `/api/{api_version}/server/{admin_path}/boot-assets` | Global Server Admin; list instance boot assets and safe provenance/checksum metadata. |
| POST | `/api/{api_version}/server/{admin_path}/boot-assets` | Global Server Admin; upload a bounded multipart boot asset with optional integrity metadata. |
| POST | `/api/{api_version}/server/{admin_path}/boot-assets/import` | Global Server Admin; import an operator-provided HTTP(S) URL with size limit and optional digest. |
| GET | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}` | Global Server Admin; read asset metadata and import/verification status, never filesystem paths. |
| GET | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}/content` | Global Server Admin; stream a published, verified boot asset for authenticated cluster replication, with its content length and SHA-256 headers. |
| DELETE | `/api/{api_version}/server/{admin_path}/boot-assets/{asset_id}` | Global Server Admin; revoke/remove an asset after checking profile references. |
| POST | `/api/{api_version}/server/{admin_path}/agents/signing-key/rotate` | Server Admin account token (scope other than `agent`); require current password and a second factor when configured, queue a signed 30-day rollover for every registered agent and atomically replace the shared signing key; return new and previous key IDs and queued-agent count. |
| POST | `/api/{api_version}/server/{admin_path}/agents/signing-key/revoke` | Server Admin account token (scope other than `agent`); require current password and a second factor when configured, accept an old 16-character lowercase hexadecimal key ID, and queue its revocation signed by the current key; return revoked key ID and queued-agent count. |
| GET | `/api/{api_version}/server/{admin_path}/tftp/access` | Global Server Admin; return `{ "mode": "private", "cidrs": [] }`, `{ "mode": "all", "cidrs": [] }`, or `{ "mode": "custom", "cidrs": ["..."] }` in the standard API envelope. Custom CIDRs are canonicalized, deduplicated, and sorted. |
| PATCH | `/api/{api_version}/server/{admin_path}/tftp/access` | Global Server Admin; accept exactly one of `{ "mode": "all" }`, `{ "mode": "private" }`, or `{ "cidrs": ["192.168.4.0/24", "2001:db8::/64"] }`. The CIDR array must be non-empty and contain only valid IPv4/IPv6 addresses or prefixes; bare addresses are normalized to `/32` or `/128`. Unknown fields answer `400`, invalid modes or prefixes answer `422`; success persists and immediately applies the effective policy, returning the same mode/CIDRs object as GET. This setting does not change HTTP(S) boot-download access. |
| GET | `/api/{api_version}/server/{admin_path}/network/i2p` | Server Admin; read I2P provider state and the `enabled`, `binary`, and `sam_address` settings. |
| PATCH | `/api/{api_version}/server/{admin_path}/network/i2p` | Global Server Admin; merge and validate the supplied I2P settings, persist them, and apply them to the live provider. |
| POST | `/api/{api_version}/server/{admin_path}/network/i2p/validate` | Server Admin; validate supplied settings without saving or applying them. |
| POST | `/api/{api_version}/server/{admin_path}/network/i2p/restart` | Global Server Admin; restart the provider when `enabled` is true. |
| POST | `/api/{api_version}/server/{admin_path}/network/i2p/regenerate` | Global Server Admin; replace the stored destination key and restart the eepsite after explicit confirmation. |
| GET | `/api/{api_version}/server/{admin_path}/dns/conditional-forwards` | Global Server Admin; list all conditional forwarding rules and their upstream pairs without exposing credentials. |
| PATCH | `/api/{api_version}/server/{admin_path}/dns/conditional-forwards` | Global Server Admin; replace the complete rule set using `rules`, where each rule has `match_type` (`subnet`, `domain`, `tld`, or `regex`), `match_value`, optional `enabled`, and distinct `primary`/`secondary` forwarder choices (`profile`, `transport`, optional custom `endpoint`). Matchers are canonicalized and validated before an atomic save; invalid input answers `400`, and a successful save applies the rules to the live resolver. |
| GET | `/api/{api_version}/server/{admin_path}/dns/client-groups` | Global Server Admin; list client-group forwarding overrides without exposing credentials. |
| PATCH | `/api/{api_version}/server/{admin_path}/dns/client-groups` | Global Server Admin; replace all forwarding overrides using `groups`, where each group has a unique `name`, `match_type` (`credential`, `ip`, or `subnet`), `match_value` (credential ID, exact IP, or canonical subnet), optional `enabled`, and distinct `primary`/`secondary` forwarder choices. Credential matches precede exact IP and the most-specific subnet; group pairs precede conditional and default pairs. Credential IDs must reference an enabled DNS client credential. Invalid input answers `400`; saves are atomic and apply to the live resolver. |
| GET | `/api/{api_version}/server/{admin_path}/dns/client-credentials` | Global Server Admin; list DNS client credential IDs, names, enabled transports, group assignment metadata, and creation time; never return token digests, raw secrets, or certificate fingerprints. |
| POST | `/api/{api_version}/server/{admin_path}/dns/client-credentials` | Global Server Admin; create a credential with a name, enabled DoH Bearer authentication, and/or a registered DoT client-certificate SHA-256 fingerprint. Returns the stable credential ID and any new DoH secret once; stores only its SHA-256 digest. |
| POST | `/api/{api_version}/server/{admin_path}/dns/client-credentials/{credential_id}/rotate` | Global Server Admin; rotate the DoH secret for one credential and return the replacement once; the old secret stops working immediately and any DoT certificate binding remains unchanged. |
| DELETE | `/api/{api_version}/server/{admin_path}/dns/client-credentials/{credential_id}` | Global Server Admin; revoke a credential, which removes its DoH digest, DoT fingerprint, and client-group references atomically. |
| GET | `/api/{api_version}/orgs/{slug}/ddns/hosts` | Org member; list dynamic-DNS host metadata with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/ddns/hosts` | Org Editor/Admin/Owner; create a dynamic-DNS host; accepts hostname and record options, returns host metadata and its update credential once. |
| GET | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Org member; read host status and history; returns host metadata and update history. |
| PATCH | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Org Editor/Admin/Owner; change host settings; accepts changed fields, returns host metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/ddns/hosts/{host_id}` | Org Admin/Owner; remove a dynamic-DNS host; returns a deletion result. |
| POST | `/api/{api_version}/ddns/update` | Host update credential; update the caller's host addresses and optional TXT data; accepts hostname, addresses, TXT and clear options, returns update status. |
| GET | `/update` on the `ddns` host | DuckDNS-compatible update credential; accepts `domains`, `token`, `ip`, optional `txt` and `clear`; returns DuckDNS-compatible status text. |
| GET | `/nic/update` on the `ddns` host | DynDNS2/No-IP-compatible credentials; accepts hostname and address parameters; returns provider-compatible status text. |
| GET | `/update.php` on the `ddns` host | FreeDNS-compatible update credential and hostname token; updates the assigned host and returns provider-compatible status text. |
| POST | `/register` on the `ddns` host | ACME-DNS registration; accepts account registration data, returns account credentials and update hostname. |
| POST | `/update` on the `ddns` host | ACME-DNS account credentials; accepts the ACME challenge TXT value, returns update status. |
| GET | `/api/{api_version}/orgs/{slug}/data-zones` | Org member; list published dataset summaries with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/data-zones` | Org Admin/Owner; publish a dataset; accepts dataset metadata and source settings, returns dataset metadata. |
| GET | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}` | Org member; read dataset details and status; returns dataset metadata. |
| PATCH | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}` | Org Admin/Owner; update dataset settings; accepts changed fields, returns dataset metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}` | Org Admin/Owner; unpublish a dataset; returns a deletion result. |
| GET | `/api/{api_version}/orgs/{slug}/agents` | Org member; list assigned agent status and scope with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/agents` | Org Admin/Owner; enroll or assign an agent; accepts enrollment and scope settings, returns agent metadata. |
| GET | `/api/{api_version}/orgs/{slug}/agents/{agent_id}` | Org member; read agent status; returns assigned zones, policies, and health. |
| PATCH | `/api/{api_version}/orgs/{slug}/agents/{agent_id}` | Org Admin/Owner; change agent assignments; accepts changed scope and policy assignments, returns agent metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/agents/{agent_id}` | Org Admin/Owner; revoke agent enrollment; returns a revocation result. |
| GET | `/api/{api_version}/orgs/{slug}/agents/agent/binaries/{filename}` | Org-owned agent token scoped to `{slug}`; download the verified agent release binary for self-update. |
| GET | `/api/{api_version}/users/agents` | Regular User; list personal agent status and assignments with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/users/agents` | Regular User; enroll a personal agent; accepts name, tags, personal-zone and policy assignments, and registration expiry; returns metadata and a one-time credential/connection command. |
| GET | `/api/{api_version}/users/agents/{agent_id}` | Owning Regular User; read personal agent details, health, and assignments. |
| PATCH | `/api/{api_version}/users/agents/{agent_id}` | Owning Regular User; change agent name, tags, and personal-zone/policy assignments. |
| DELETE | `/api/{api_version}/users/agents/{agent_id}` | Owning Regular User; revoke and remove the personal agent and its reported metrics. |
| POST | `/api/{api_version}/users/agents/{agent_id}/token` | Owning Regular User; rotate the agent credential; returns the replacement once. |
| GET | `/api/{api_version}/users/agents/{agent_id}/metrics` | Owning Regular User; read bounded metric history. |
| POST | `/api/{api_version}/users/agents/register` | User-owned agent token; perform one-time registration and receive the server signing key metadata. |
| POST | `/api/{api_version}/users/agents/heartbeat` | User-owned agent token; report liveness and version state for that agent. |
| POST | `/api/{api_version}/users/agents/report` | User-owned agent token; submit up to 1,000 metric samples for that agent. |
| GET | `/api/{api_version}/users/agents/policy` | User-owned agent token; poll that agent's signed instructions after `after_seq`, oldest first. |
| GET | `/api/{api_version}/users/agents/agent/binaries/{filename}` | User-owned agent token; download the verified agent release binary for self-update. |
| GET | `/api/{api_version}/orgs/{slug}/zone-templates` | Org member; list reusable zone-template summaries, declared variables, and record blueprints with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/zone-templates` | Org Admin/Owner; create a reusable zone template; accepts `name`, `description`, `variables` (`[{name, default?, description?}]`) and `records` (`[{name, type, ttl, rdata}]`), returns the template. |
| GET | `/api/{api_version}/orgs/{slug}/zone-templates/{template_id}` | Org member; read a template; returns its fields, variables, and record blueprints. |
| PATCH | `/api/{api_version}/orgs/{slug}/zone-templates/{template_id}` | Org Admin/Owner; update a template; accepts any subset of `name`, `description`, `variables` and `records`, returns the template. |
| DELETE | `/api/{api_version}/orgs/{slug}/zone-templates/{template_id}` | Org Admin/Owner; delete a template; returns `{ "deleted": true }`. |
| GET | `/api/{api_version}/orgs/{slug}/blocklists` | Org member; list blocklist feed status and policy scope with standard `page`/`limit` pagination. |
| POST | `/api/{api_version}/orgs/{slug}/blocklists` | Org Admin/Owner; subscribe to a blocklist feed; accepts feed URL, format, and policy scope, returns feed status. |
| GET | `/api/{api_version}/orgs/{slug}/blocklists/{list_id}` | Org member; read feed status and counts; returns feed metadata. |
| PATCH | `/api/{api_version}/orgs/{slug}/blocklists/{list_id}` | Org Admin/Owner; update feed settings; accepts changed fields, returns feed metadata. |
| DELETE | `/api/{api_version}/orgs/{slug}/blocklists/{list_id}` | Org Admin/Owner; unsubscribe from a feed; returns a deletion result. |
| GET | `/api/{api_version}/orgs/{slug}/git-sync` | Org member; read zone synchronization status; returns remote and sync state without credentials. |
| PATCH | `/api/{api_version}/orgs/{slug}/git-sync` | Org Admin/Owner; configure zone synchronization; accepts remote and credential settings, returns sync state without secrets. |
| POST | `/api/{api_version}/orgs/{slug}/git-sync/push` | Org Admin/Owner; push zone changes; returns the resulting revision and sync status. |
| GET | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records` | Org member; list dataset entries; accepts filters and paging, returns matching entries. |
| POST | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records` | Org Editor/Admin/Owner; add a dataset entry; accepts entry data, returns the created entry. |
| GET | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}` | Org member; read a dataset entry; returns entry details. |
| PATCH | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}` | Org Editor/Admin/Owner; update a dataset entry; returns the updated entry. |
| DELETE | `/api/{api_version}/orgs/{slug}/data-zones/{dataset_id}/records/{record_id}` | Org Admin/Owner; delete a dataset entry; returns a deletion result. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys` | Org member; list public DNSSEC key metadata; returns key roles and lifecycle status. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/dnssec/keys/{key_id}/rotate` | Org Admin/Owner; rotate a signing key; returns public key metadata and rollover status. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/transfers` | Org member; inspect transfer status and history; returns transfer summaries. |
| POST | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/transfers/notify` | Org Admin/Owner; send a zone-change notification; returns notification status. |
| GET | `/api/{api_version}/orgs/{slug}/zones/{zone_id}/query-log` | Org member; read query events for the zone; accepts filters and paging, returns org-scoped query summaries. |
| GET | `/api/{api_version}/orgs/{slug}/analytics` | Org member; read zone analytics; accepts optional inclusive `since` and exclusive `until` RFC3339 bounds, returns retained query count and average latency in microseconds. |
| GET | `/api/{api_version}/data/{dataset}/search` | Public; search a published dataset; accepts query and paging parameters, returns matching entries. |
| GET | `/api/{api_version}/data/{dataset}/{key}` | Public; read a published dataset entry; returns the public representation. |
| GET | `/search` on the cve host | Public; search the CVE dataset; accepts query and paging parameters, returns matching CVE summaries. |
| GET | `/{cve_id}` on the cve host | Public; resolve a CVE identifier in a browser; redirects to the authoritative reference. |
| GET | `/dns-query` on the apex or `dns` host | Public DNS query; accepts a DNS message using the DoH GET encoding, returns a DNS message. |
| POST | `/dns-query` on the apex or `dns` host | Public DNS query; accepts a DNS message body, returns a DNS message. |
| GET | `/{dataset}/{key}` on the data host | Public; read a published dataset entry; returns its public representation. |
| GET | `/pxeboot/{profile_id}/{asset_path}` on the apex or optional `pxe` host | PXE client; read only an asset selected by its published boot profile; no directory listing or write operation. The `pxe` host's `/pxeboot/*` path is an in-process alias, never a redirect. |
| GET | `/` on the `whoami` host | Public; returns JSON `{client_ip, transport, ecs, resolver_path}`. `client_ip` honors only configured trusted-proxy headers; `transport` is the effective HTTP scheme (`http` or `https`); `ecs` and `resolver_path` are `null` because this HTTP request contains no DNS query metadata. |
| GET | `/rdap/domain/{domain}` on the `rdap` host | Public; look up domain registration data; returns an RFC 9082 domain object. |
| GET | `/rdap/nameserver/{nameserver}` on the `rdap` host | Public; look up nameserver data; returns an RFC 9082 nameserver object. |
| GET | `/data/{dataset}/{key}` on the `data` host | Public; read a published data-zone item; returns the dataset's public representation. |

### Page routes

| Method | Path | Page or action | Auth | Purpose | Form fields | Paired API route |
|---|---|---|---|---|---|---|
| GET | `/` | PXE setup guide | Public | On the optional `pxe` host, explain the redxt PXE service and give setup instructions. | N/A | N/A |
| GET | `/pxeboot` | PXE setup guide alias | Public | On the apex or optional `pxe` host, serve the same setup instructions directly; this is an in-process alias, never an HTTP redirect. Without the `pxe` host, the apex path is the setup page. | N/A | N/A |
| GET | `/pxeboot/{profile_id}/windows.ipxe` | Windows iPXE script | PXE client | Generate a profile-specific, read-only HTTP-SAN script for its published Windows ISO, subject to the profile's HTTP(S) CIDR policy. | N/A | N/A |
| GET | `/pxeboot/{profile_id}/{asset_path...}` | PXE boot asset | Public | Serve a published asset selected by the boot profile, with profile CIDR policy and filesystem confinement; read only, no directory listing or write operation. | N/A | N/A |
| GET | `/users/domains` | Personal domains | Regular User | List the signed-in user's custom domains. | N/A | N/A |
| GET | `/users/domains/add` | Add personal domain | Regular User | Show the domain claim form. | N/A | N/A |
| POST | `/users/domains/add` | Claim personal domain | Regular User | Create a pending personal domain claim. | `domain` | `POST /api/{api_version}/users/domains` |
| GET | `/users/domains/{domain}` | Personal domain detail | Owning Regular User | View status and management actions for the owned domain. | N/A | N/A |
| GET | `/users/domains/{domain}/dns` | Custom domain DNS instructions | Owning Regular User | View ownership verification and routing records. | N/A | N/A |
| GET | `/users/domains/{domain}/ssl` | Personal domain SSL | Owning Regular User | View certificate status and renewal options. | N/A | N/A |
| POST | `/users/domains/{domain}/ssl` | Configure personal domain SSL | Owning Regular User | Configure ACME challenge and optional DNS credentials. | `challenge`, optional `provider`, optional `credentials` | `POST /api/{api_version}/users/domains/{domain}/ssl` |
| POST | `/users/domains/{domain}/ssl/renew` | Renew personal domain SSL | Owning Regular User | Force renewal of the owned certificate. | No form fields | `POST /api/{api_version}/users/domains/{domain}/ssl/renew` |
| POST | `/users/domains/{domain}/verify` | Verify personal domain | Owning Regular User | Verify published TXT ownership record. | No form fields | `POST /api/{api_version}/users/domains/{domain}/verify` |
| GET | `/users/domains/{domain}/delete` | Personal domain delete confirmation | Owning Regular User | Confirm release of the personal domain. | N/A | N/A |
| POST | `/users/domains/{domain}/delete` | Release personal domain | Owning Regular User | Release the domain after exact typed-name confirmation. | `confirm` | `DELETE /api/{api_version}/users/domains/{domain}` |
| GET | `/orgs/{slug}/domains` | Organization domains | Org Owner/Admin | List the organization's custom domains. | N/A | N/A |
| GET | `/orgs/{slug}/domains/add` | Add organization domain | Org Owner/Admin | Show the organization domain claim form. | N/A | N/A |
| POST | `/orgs/{slug}/domains/add` | Claim organization domain | Org Owner/Admin | Create a pending organization domain claim. | `domain` | `POST /api/{api_version}/orgs/{slug}/domains` |
| GET | `/orgs/{slug}/domains/{domain}` | Organization domain detail | Org Owner/Admin | View status and management actions for the organization domain. | N/A | N/A |
| GET | `/orgs/{slug}/domains/{domain}/dns` | Organization domain DNS instructions | Org Owner/Admin | View ownership verification and routing records. | N/A | N/A |
| GET | `/orgs/{slug}/domains/{domain}/ssl` | Organization domain SSL | Org Owner/Admin | View certificate status and renewal options. | N/A | N/A |
| POST | `/orgs/{slug}/domains/{domain}/ssl` | Configure organization domain SSL | Org Owner/Admin | Configure ACME challenge and optional DNS credentials. | `challenge`, optional `provider`, optional `credentials` | `POST /api/{api_version}/orgs/{slug}/domains/{domain}/ssl` |
| POST | `/orgs/{slug}/domains/{domain}/ssl/renew` | Renew organization domain SSL | Org Owner/Admin | Force renewal of the organization's certificate. | No form fields | `POST /api/{api_version}/orgs/{slug}/domains/{domain}/ssl/renew` |
| POST | `/orgs/{slug}/domains/{domain}/verify` | Verify organization domain | Org Owner/Admin | Verify the published TXT ownership record. | No form fields | `POST /api/{api_version}/orgs/{slug}/domains/{domain}/verify` |
| GET | `/orgs/{slug}/domains/{domain}/delete` | Organization domain delete confirmation | Org Owner/Admin | Confirm release of the organization domain. | N/A | N/A |
| POST | `/orgs/{slug}/domains/{domain}/delete` | Release organization domain | Org Owner/Admin | Release the domain after exact typed-name confirmation. | `confirm` | `DELETE /api/{api_version}/orgs/{slug}/domains/{domain}` |
| POST | `/orgs/{slug}/domains/{domain}` | Change domain purpose | Org Owner/Admin | Select which supported surface the verified domain serves. | `purpose` | `PATCH /api/{api_version}/orgs/{slug}/domains/{domain}` |
| GET | `/server/{admin_path}/domains` | All custom domains | Global Server Admin | Review every user- and organization-owned custom domain. | N/A | N/A |
| GET | `/server/{admin_path}/domains/{domain}` | Custom domain detail | Global Server Admin | Review domain ownership, verification, SSL, status, and audit history. | N/A | N/A |
| POST | `/server/{admin_path}/domains/{domain}/suspend` | Suspend custom domain | Global Server Admin | Stop serving a domain while preserving its claim and verification. | `reason` | `POST /api/{api_version}/server/{admin_path}/domains/{domain}/suspend` |
| POST | `/server/{admin_path}/domains/{domain}/unsuspend` | Unsuspend custom domain | Global Server Admin | Restore a previously suspended verified domain. | No form fields | `POST /api/{api_version}/server/{admin_path}/domains/{domain}/unsuspend` |
| POST | `/server/{admin_path}/domains/{domain}/delete` | Force delete custom domain | Global Server Admin | Release any claim after exact typed-name confirmation. | `confirm` | `DELETE /api/{api_version}/server/{admin_path}/domains/{domain}` |
| GET | `/orgs/{slug}/zones/{zone_id}` | Zone detail | Org member | View zone status and records. | N/A | N/A |
| GET | `/orgs/{slug}/zones/{zone_id}/dnssec/export` | Export DNSSEC DS records | Org member | Download KSK/CSK DS records as plain text for manual registrar configuration. | N/A | N/A |
| GET | `/orgs/{slug}/zone-migrations/live-preview` | BIND live migration preview | Org member with `zones:manage` | Show the no-JavaScript migration preview form and any sanitized report; never repopulate named.conf text or TSIG secrets after submission. | N/A | N/A |
| POST | `/orgs/{slug}/zone-migrations/live-preview` | Preview BIND migration | Org member with `zones:manage` | Analyze named.conf and attempt bounded AXFR for declared zones, returning a sanitized report without creating zones or keys. | `csrf_token`, `configuration`, optional `endpoint`, optional `tsig_key_name`, optional `tsig_algorithm`, optional `tsig_secret` | `POST /api/{api_version}/orgs/{slug}/zone-migrations/live-preview` |
| POST | `/orgs/{slug}/zone-migrations/apply` | Apply BIND migration | Org member with `zones:manage` | Explicitly analyze and import zones and TSIG keys that map safely; show per-zone status and one-time verification challenges, never echo named.conf or TSIG secrets. | `csrf_token`, `configuration`, optional `endpoint`, optional `tsig_key_name`, optional `tsig_algorithm`, optional `tsig_secret` | `POST /api/{api_version}/orgs/{slug}/zone-migrations/apply` |
| GET | `/orgs/{slug}/zones/{zone_id}/history` | Zone history | Org member | View saved zone versions. | N/A | N/A |
| GET | `/orgs/{slug}/zones/{zone_id}/history/{version_id}` | Zone version | Org member | View a saved zone version and its changes. | N/A | N/A |
| POST | `/orgs/{slug}/zones` | Create zone | Org Admin/Owner | Create a zone from the organization page. | `name`, `kind`, optional `template_id`, optional `variables_json` | `POST /api/{api_version}/orgs/{slug}/zones` |
| POST | `/orgs/{slug}/zones/{zone_id}` | Save zone settings | Org Admin/Owner | Change zone settings. | `kind`, `view`, `serial_policy`, `soa_mname`, `soa_rname`, `refresh`, `retry`, `expire`, `minimum_ttl`, `soa_ttl`, `default_ttl` | `PATCH /api/{api_version}/orgs/{slug}/zones/{zone_id}` |
| POST | `/orgs/{slug}/zones/{zone_id}/delete` | Delete zone | Org Admin/Owner | Delete a zone. | `confirm=delete` | `DELETE /api/{api_version}/orgs/{slug}/zones/{zone_id}` |
| POST | `/orgs/{slug}/zones/{zone_id}/verification` | Verify zone | Org Admin/Owner | Check zone ownership. | No form fields | `POST /api/{api_version}/orgs/{slug}/zones/{zone_id}/verification` |
| POST | `/orgs/{slug}/zones/{zone_id}/records` | Add record | Org Editor/Admin/Owner | Add a DNS record. | `name`, `type`, `ttl`, `rdata` | `POST /api/{api_version}/orgs/{slug}/zones/{zone_id}/records` |
| POST | `/orgs/{slug}/zones/{zone_id}/records/{record_id}` | Update record | Org Editor/Admin/Owner | Change a DNS record. | `name`, `type`, `ttl`, `rdata` | `PATCH /api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` |
| POST | `/orgs/{slug}/zones/{zone_id}/records/{record_id}/remove` | Delete record | Org Admin/Owner | Delete a DNS record. | No form fields | `DELETE /api/{api_version}/orgs/{slug}/zones/{zone_id}/records/{record_id}` |
| GET | `/orgs/{slug}/dhcp` | DHCP scopes | Org member | View authorized DHCPv4/v6 scopes and status. | N/A | N/A |
| GET | `/orgs/{slug}/dhcp/scopes/add` | Add DHCP scope | Org Admin/Owner | Show a DHCPv4/v6 scope form. | N/A | N/A |
| POST | `/orgs/{slug}/dhcp/scopes/add` | Create DHCP scope | Org Admin/Owner | Create a validated scope and its options. | `family`, `subnet`, `pool_start`, `pool_end`, `server_assignments`, relay and option fields, optional `boot_profile_id` | `POST /api/{api_version}/orgs/{slug}/dhcp/scopes` |
| GET | `/orgs/{slug}/dhcp/scopes/{scope_id}` | DHCP scope detail | Org member | View pool, reservations, lease status, relay, and boot selection. | N/A | N/A |
| POST | `/orgs/{slug}/dhcp/scopes/{scope_id}` | Save DHCP scope | Org Admin/Owner | Update scope and boot options. | Scope fields from the create form | `PATCH /api/{api_version}/orgs/{slug}/dhcp/scopes/{scope_id}` |
| GET | `/orgs/{slug}/dhcp/leases` | DHCP leases | Org member with lease-read scope | Review leases in the organization with bounded filters. | N/A | N/A |
| POST | `/orgs/{slug}/dhcp/leases/{lease_id}/release` | Release DHCP lease | Org Admin/Owner | Release a selected lease and apply configured DNS cleanup. | `confirm=release` | `POST /api/{api_version}/orgs/{slug}/dhcp/leases/{lease_id}/release` |
| GET | `/orgs/{slug}/boot-profiles` | Boot profiles | Org member | View profiles available to the organization. | N/A | N/A |
| GET | `/orgs/{slug}/boot-profiles/add` | Add boot profile | Org Admin/Owner | Choose published media and compatible architecture/firmware selections. | N/A | N/A |
| POST | `/orgs/{slug}/boot-profiles/add` | Create boot profile | Org Admin/Owner | Publish a profile for assignment to authorized DHCP scopes. | `name`, `asset_id`, architecture/firmware match fields, boot selection | `POST /api/{api_version}/orgs/{slug}/boot-profiles` |
| GET | `/orgs/{slug}/boot-profiles/{profile_id}` | Boot profile detail | Org member | Review profile media, architecture matches, and scope assignments. | N/A | N/A |
| POST | `/orgs/{slug}/boot-profiles/{profile_id}` | Save boot profile | Org Admin/Owner | Change profile boot selections and authorized scope assignments. | `name`, `asset_id`, architecture/firmware match fields, boot selection | `PATCH /api/{api_version}/orgs/{slug}/boot-profiles/{profile_id}` |
| GET | `/server/{admin_path}/boot-assets` | Boot asset library | Global Server Admin | Review published and pending imported boot assets, provenance, checksums, and references. | N/A | N/A |
| GET | `/server/{admin_path}/boot-assets/add` | Add boot asset | Global Server Admin | Show upload and HTTP(S) import options. | N/A | N/A |
| POST | `/server/{admin_path}/boot-assets/add` | Upload boot asset | Global Server Admin | Upload and validate an image or boot file into the managed catalog. | `file`, optional `name`, optional `expected_digest` | `POST /api/{api_version}/server/{admin_path}/boot-assets` |
| POST | `/server/{admin_path}/boot-assets/import` | Import boot asset | Global Server Admin | Fetch an operator-provided HTTP(S) download link into the managed catalog. | `url`, `max_size`, optional `expected_digest` | `POST /api/{api_version}/server/{admin_path}/boot-assets/import` |
| POST | `/server/{admin_path}/boot-assets/{asset_id}/delete` | Remove boot asset | Global Server Admin | Revoke an asset after exact-name confirmation and reference checks. | `confirm` | `DELETE /api/{api_version}/server/{admin_path}/boot-assets/{asset_id}` |
| GET | `/server/{admin_path}/agents` | Agent management | Global Server Admin | Review registered agents and the active signing key; expose key actions only when the agent signing key is configured. | N/A | N/A |
| POST | `/server/{admin_path}/agents/signing-key/rotate` | Rotate agent signing key | Server Admin | Require fresh password and configured second-factor proof, queue signed rollover envelopes, and rotate the key atomically. | `current_password`, `totp_code` or passkey challenge fields | `POST /api/{api_version}/server/{admin_path}/agents/signing-key/rotate` |
| POST | `/server/{admin_path}/agents/signing-key/revoke` | Revoke old agent signing key | Server Admin | Require fresh password and configured second-factor proof, then queue a revocation signed by the active key. | `kid`, `current_password`, `totp_code` or passkey challenge fields | `POST /api/{api_version}/server/{admin_path}/agents/signing-key/revoke` |
| GET | `/server/{admin_path}/tftp/access` | TFTP access policy | Global Server Admin | Review the default private-range policy or the active TFTP client CIDRs. | N/A | N/A |
| POST | `/server/{admin_path}/tftp/access` | Save TFTP access policy | Global Server Admin | Set `all`, restore `private`, or replace the TFTP client CIDR allowlist; HTTP(S) boot access is unchanged. The form works without JavaScript. | `mode` (`all`, `private`, or `custom`), newline-separated `cidrs` when custom | `PATCH /api/{api_version}/server/{admin_path}/tftp/access` |
| GET | `/server/{admin_path}/network/i2p` | I2P eepsite | Global Server Admin | Review provider state, binary or SAM address, uptime, and active destination; edit settings or request a provider restart. The form works without JavaScript. | N/A | N/A |
| POST | `/server/{admin_path}/network/i2p` | Save I2P settings | Global Server Admin | Save the enabled state, i2pd binary path, and external SAM address. | `enabled`, `binary`, `sam_address` | `PATCH /api/{api_version}/server/{admin_path}/network/i2p` |
| POST | `/server/{admin_path}/network/i2p/validate` | Validate I2P settings | Global Server Admin | Validate the supplied settings without saving or applying them. | `enabled`, `binary`, `sam_address` | `POST /api/{api_version}/server/{admin_path}/network/i2p/validate` |
| POST | `/server/{admin_path}/network/i2p/restart` | Restart I2P | Global Server Admin | Restart the enabled provider and rebind its local HTTP backend. | No form fields | `POST /api/{api_version}/server/{admin_path}/network/i2p/restart` |
| POST | `/server/{admin_path}/network/i2p/regenerate` | Regenerate I2P destination | Global Server Admin | Require confirmation, replace the destination key, and restart the eepsite. | `confirm=1` | `POST /api/{api_version}/server/{admin_path}/network/i2p/regenerate` |
| GET | `/server/{admin_path}/dns/forwarding` | Conditional DNS forwarding | Global Server Admin | Review instance-wide forwarding rules and upstream pairs. | N/A | N/A |
| POST | `/server/{admin_path}/dns/forwarding` | Save DNS forwarding | Global Server Admin | Replace conditional forwarding rules and client-group credential/IP/subnet overrides. The no-JavaScript form accepts JSON arrays with distinct primary and secondary upstream choices; credential matches precede exact-IP and subnet matches, and client-group pairs precede conditional and default pairs. | `rules_json`, `groups_json` | `PATCH /api/{api_version}/server/{admin_path}/dns/conditional-forwards` |
| GET | `/server/{admin_path}/dns/client-credentials` | DNS client credentials | Global Server Admin | Review credential metadata, registered transports, and group assignments; secrets and fingerprints are never shown. | N/A | N/A |
| POST | `/server/{admin_path}/dns/client-credentials` | Create DNS client credential | Global Server Admin | Register DoH Bearer and/or DoT client-certificate identity for client-group matching. The new DoH secret is shown once on the redirected page through the encrypted one-use delivery record. | `name`, `doh_enabled`, optional `dot_certificate_sha256` | `POST /api/{api_version}/server/{admin_path}/dns/client-credentials` |
| POST | `/server/{admin_path}/dns/client-credentials/{credential_id}/rotate` | Rotate DoH client credential | Global Server Admin | Replace one DoH secret and show it once; retain the DoT certificate binding. | No form fields | `POST /api/{api_version}/server/{admin_path}/dns/client-credentials/{credential_id}/rotate` |
| POST | `/server/{admin_path}/dns/client-credentials/{credential_id}/delete` | Revoke DNS client credential | Global Server Admin | Revoke both transport credentials and remove client-group references. | No form fields | `DELETE /api/{api_version}/server/{admin_path}/dns/client-credentials/{credential_id}` |
| POST | `/orgs/{slug}/zones/{zone_id}/history/{version_id}/restore` | Restore zone version | Org Admin/Owner | Restore a saved zone version. | `confirm=restore` | `POST /api/{api_version}/orgs/{slug}/zones/{zone_id}/history/{version_id}/restore` |
| GET | `/orgs/{slug}/security/sessions` | Organization sessions | Org Owner/Admin | View active sessions held by organization members. | N/A | N/A |
| POST | `/orgs/{slug}/security/sessions/{session_id}/revoke` | End member session | Org Owner/Admin | End a member session; an Admin cannot end the Owner's session. | No form fields | `DELETE /api/{api_version}/orgs/{slug}/security/sessions/{session_id}` |
| GET | `/users/agents` | Personal agents | Regular User | View and manage agents for personal resources. | N/A | N/A |
| POST | `/users/agents` | Enroll personal agent | Regular User | Enroll an agent for personal resources. | `name`, comma-separated `tags`, `zone_scope`, repeated `zone_ids`, repeated `policy_ids`, `registration_window` | `POST /api/{api_version}/users/agents` |
| GET | `/users/agents/{agent_id}` | Personal agent detail | Owning Regular User | View an agent's status, assignments, and recent metrics. | N/A | N/A |
| POST | `/users/agents/{agent_id}` | Update personal agent | Owning Regular User | Change an agent's name, tags, and assignments. | `name`, comma-separated `tags`, `zone_scope`, repeated `zone_ids`, repeated `policy_ids` | `PATCH /api/{api_version}/users/agents/{agent_id}` |
| POST | `/users/agents/{agent_id}/token` | Rotate personal agent token | Owning Regular User | Replace an agent's credential. | No form fields | `POST /api/{api_version}/users/agents/{agent_id}/token` |
| POST | `/users/agents/{agent_id}/delete` | Remove personal agent | Owning Regular User | Remove an agent and its reported metrics. | `confirm=1` | `DELETE /api/{api_version}/users/agents/{agent_id}` |

### Homepage

title: redxt
description: A self-hosted, standards-compliant DNS, DHCP, PXE/network-boot, and TFTP platform.
actions:
  - id: login
    label: Log in
    url: /server/auth/login
sections:
  - id: getting-started
    title: Getting started
    description: Check the server health endpoint to confirm that the HTTP service is reachable.
    items:
      - id: about
        label: About
        description: Read the product scope and current capabilities.
        url: /server/about
      - id: help
        label: Help
        description: Find service guidance and operational examples.
        url: /server/help
