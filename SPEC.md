# Project-specific spec

## Optional PART activation

The product plan in IDEA.md explicitly selects these optional capabilities; implement their complete requirements as mandatory for this project:

- PART 34: Multi-User
- PART 35: Organizations (requires PART 34)
- PART 36: Custom Domains

## App reset

app_reset: true
set_by: specification
reset_cutoff: 202701020839

## Zone history contract

## Restore reauthentication state

- The one-time restore reauthentication marker is server-owned state in `restore_reauth_state` (`srv_restore_reauth_state` in a shared remote database), keyed by `id = 1`. `pending` is `1` until the preserved Primary Admin completes reauthentication, then becomes `0`; `updated_at` records each transition. The proof token remains in the versioned `app_secrets` table and is never stored in this row.

- A zone version is an append-only snapshot of the canonical BIND master file for one zone. The snapshot contains `$ORIGIN`, `$TTL`, the SOA record, and the zone's records in deterministic order. The existing `zone_versions.content` column stores this file; `serial` stores the SOA serial represented by it.
- Create and import establish the first version. A successful zone-content mutation appends a version in the same database transaction as the mutation. A no-op that leaves the canonical master file unchanged does not append a duplicate version.
- Each version's `diff` is a deterministic unified line diff from the immediately preceding snapshot. The first version's diff marks every line as added. Versions are never edited or removed while their zone exists; zone deletion follows the existing cascading foreign-key behavior.
- List history newest first and return each version's numeric ID, serial, timestamp, and a concise change summary. Read one version by its ID and return its canonical master file and diff. Both reads require organization membership and scope the zone and version together to the requested organization.
- Restore parses the saved master file and verifies that its origin is the current zone's name. It replaces that zone's records and SOA values while preserving the zone's kind, view, verification state, and DNSSEC settings. Restore is allowed to organization Owners and Admins only and runs atomically. When it changes the canonical master file it appends a new version; it never rewrites the historical version being restored. Restoring content already current is a no-op and does not append a duplicate.
- Every successful content mutation, including restore, advances the SOA serial using the zone's configured policy. `date` uses UTC `YYYYMMDDnn` (starting at `00` each day); `unixtime` uses current UTC Unix seconds. If either candidate is not newer than the existing serial under RFC 1982 arithmetic, advance the existing serial by one. `increment` always advances the existing serial by one. Arithmetic wraps as an unsigned 32-bit RFC 1982 serial; imported serials are retained for the initial snapshot.
- Restore appends an organization audit event containing the zone and source version IDs. It does not include zone content or record values in the audit event.

## GSS-TSIG identity management contract

- Each identity belongs to exactly one organization and maps one Kerberos principal (and optional realm) to zone-scoped DNS UPDATE grants. The principal is unique within an organization. Kerberos tickets, passwords, and keytab material are never stored in the identity table or returned by the API; server-side acceptor credentials are configured separately.
- Grants use the same validated zone, owner-name, and record-type constraints as TSIG grants, but every action must be `update`. Identities cannot authorize transfers, NOTIFY, or other operations. Authentication and authorization failures fail closed and must not reveal whether a principal exists outside the requested organization.
- `GET /keys/gss-tsig` and `GET /keys/gss-tsig/{identity_id}` require organization membership and key-read permission. `POST`, `PATCH`, and `DELETE` require organization Admin or Owner key-management permission. All reads are organization-scoped. `DELETE` disables the mapping instead of deleting it so audit history and principal uniqueness are retained.
- Create accepts `principal`, optional `realm`, and required `grants`. Patch fields are optional; omitted fields retain their current values. An empty grants list removes all update permissions. Disabling an identity immediately prevents new authentication from authorizing updates.
- Create, grant/realm changes, disable, and re-enable are committed with organization audit events in the same transaction. Audit details may include the principal, realm, and enabled state, but never credentials, tickets, update contents, or DNS record data.
- The DNS acceptor uses the `DNS/{server FQDN}` service principal and external system keytab credentials (`KRB5_KTNAME`, defaulting to `/etc/krb5.keytab`). GSS TKEY negotiation is limited to 10 rounds and 1,024 in-memory contexts; incomplete negotiations expire after five minutes and established contexts expire with their Kerberos ticket. GSS-API tokens are binary on the wire and must be converted at the DNS library boundary.
- The identity API configures authorization only. RFC 3645 TKEY negotiation and per-context GSS security are available only when interoperable UDP and TCP UPDATE flows pass protocol tests, including real-KDC integration coverage.

## BIND migration network access

- Live BIND migration AXFR follows the IDEA.md project setting `dns.migration.allow_private_targets`: only validated public unicast destinations are allowed by default; RFC 1918 IPv4 and IPv6 unique-local targets are also permitted when the setting is enabled. Loopback, link-local, multicast, unspecified, carrier-grade NAT, and cloud metadata destinations remain refused.
- Resolve a migration hostname once, validate every returned address against the selected policy, reject mixed public/private answer sets, and connect directly to one of those validated addresses. Do not resolve the hostname again while connecting.
- The migration preview route requires organization `zones:manage` permission. TSIG credentials are request-only, never stored or returned, and never included in logs or errors. Transfers use TCP with bounded time, record count, and response size.

## DNS dnstap export

- `dns.dnstap.enabled` defaults to `false`; `dns.dnstap.socket` defaults to `dnstap.sock` and is a safe basename beneath `{log_dir}`. The Server Admin settings page and authenticated GET/PATCH API expose both settings. PATCH validates the complete candidate before saving and applies the exporter without restarting DNS listeners.
- When enabled, the server connects as a Frame Streams client to `{log_dir}/{dns.dnstap.socket}` and emits standard `protobuf:dnstap.Dnstap` frames. Each completed client query/response is one `CLIENT_RESPONSE` message containing packed DNS request and response messages, timestamps, transport, and client/server socket addresses. Do53 UDP/TCP, DoT, DoQ, and DoH are included; DoQ omits `socket_protocol` because the dnstap protocol enum has no DoQ value. DNS UPDATE and zone transfer operations are excluded.
- The exporter is node-local. Each cluster node sends only exchanges it handled; events are not replayed, mirrored, or forwarded by another node. A bounded queue prevents a slow or unavailable consumer from delaying DNS responses. Saturation, encoding failures, or write failures drop the affected event, increment the drop counter, and log a sanitized DNS error. The socket consumer must be available to the redxt service account.
- Export contains full DNS question names, records, and client/server addresses. It is disabled by default; operators enable it only when the local socket consumer and its downstream SIEM have appropriate access and retention controls. The exporter is a DNS protocol stream, never an HTTP webhook.
