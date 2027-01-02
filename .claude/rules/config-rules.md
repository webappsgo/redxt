# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never hardcode development values or secrets.
- Never store credentials in the public configuration file or expose them in responses/logs.
- Remove unknown keys from writable configuration files with a byte-exact
  `.bak` backup and atomic rewrite; do not warn about unknown keys. Leave
  unparseable files untouched.

## CRITICAL - ALWAYS DO
- Detect runtime environment and select documented defaults.
- Validate configuration on the server and warn with the setting's source and name.
- Keep secrets in private `secrets.yml`; create and persist generated secrets before serving requests.
- Resolve configuration by the PART 12 precedence and drop-in merge rules.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where is server config? | `{config_dir}/server.yml` | PART 5 |
| Where are secrets? | Private `secrets.yml` | PART 12 |
| How are development values selected? | Runtime detection | PART 6 |
| How are DHCP listeners configured? | `dhcpv4` and `dhcpv6` each have `enabled`, bind `address`, and `port`, plus an explicitly configured `advertise_address` for relay replies and PXE/TFTP options; DHCPv6 also accepts a canonical hex `server_duid`, generated from the persistent node identity and saved when omitted; early startup reads bind settings before privileged binds and supports `DHCPV4_PORT`/`DHCPV6_PORT` overrides | PART 8 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Config drop-in | A sorted YAML file under `server.d/` merged over `server.yml` |
| Secret | Credential material kept outside public configuration |

## QUICK REFERENCE
Apply configuration precedence, strict validation, private permissions, and atomic persistence from AI.md. Never guess a default.

---
For complete details, see AI.md PART 5, 6, 12
