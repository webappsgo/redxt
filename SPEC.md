# Project-specific spec

## Optional PART activation

The product plan in IDEA.md explicitly selects these optional capabilities; implement their complete requirements as mandatory for this project:

- PART 34: Multi-User
- PART 35: Organizations (requires PART 34)
- PART 36: Custom Domains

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
