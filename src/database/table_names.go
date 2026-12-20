package database

import (
	"regexp"
	"strings"
	"sync"
)

var (
	schemaTableNamePattern   = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)`)
	sqlTableReferencePattern = regexp.MustCompile(`(?i)(\b(?:CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE\s+|DROP\s+TABLE\s+(?:(?:IF\s+)?NOT\s+EXISTS\s+)?|INSERT\s+INTO\s+|UPDATE\s+|DELETE\s+FROM\s+|FROM\s+|JOIN\s+|REFERENCES\s+|TRUNCATE(?:\s+TABLE)?\s+))([a-z_][a-z0-9_]*)\b`)
	createIndexTablePattern  = regexp.MustCompile(`(?i)(\bCREATE\s+(?:UNIQUE\s+)?INDEX\b[^;]*?\bON\s+)([a-z_][a-z0-9_]*)\b`)
	tableQualifierPattern    = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_]*)\s*\.`)
	tableAliasPattern        = regexp.MustCompile(`(?i)\b(?:FROM|JOIN|UPDATE|INTO|REFERENCES)\s+([a-z_][a-z0-9_]*)(?:\s+(?:AS\s+)?([a-z_][a-z0-9_]*))?`)
	tableOwnersOnce          sync.Once
	tableOwners              map[string]string
)

// TableName resolves a logical schema name to the physical name for this
// database. SQLite keeps the unprefixed names in its separate files; remote
// SQL databases, including libSQL/Turso, prefix server and user tables.
func TableName(db *DB, logicalName string) string {
	if db == nil {
		return logicalName
	}
	return resolveTableName(db.Driver(), logicalName)
}

func resolveTableName(driver, logicalName string) string {
	if driver != DriverPostgres && driver != DriverMySQL && driver != DriverMSSQL && driver != DriverLibSQL {
		return logicalName
	}
	if strings.HasPrefix(logicalName, "srv_") || strings.HasPrefix(logicalName, "usr_") {
		return logicalName
	}
	owner := schemaTableOwner(logicalName)
	if owner == "" {
		return logicalName
	}
	return owner + "_" + logicalName
}

func schemaTableOwner(name string) string {
	tableOwnersOnce.Do(buildSchemaTableOwners)
	return tableOwners[name]
}

func buildSchemaTableOwners() {
	tableOwners = make(map[string]string)
	addSchemaTableOwners("srv", serverTables)
	addSchemaTableOwners("usr", usersTables)
	addSchemaTableOwners("usr", orgDatasetTables)
	for _, name := range []string{
		"org_blocklists",
		"org_boot_profiles",
		"org_dhcp_leases",
		"org_dhcp_reservations",
		"org_dhcp_scopes",
		"org_dns_policies",
		"org_git_sync_settings",
	} {
		tableOwners[name] = "usr"
	}
}

func addSchemaTableOwners(prefix string, statements []string) {
	for _, statement := range statements {
		for _, match := range schemaTableNamePattern.FindAllStringSubmatch(statement, -1) {
			name := strings.ToLower(match[1])
			if strings.HasPrefix(name, "srv_") || strings.HasPrefix(name, "usr_") {
				continue
			}
			if owner := tableOwners[name]; owner != "" && owner != prefix {
				delete(tableOwners, name)
				continue
			}
			tableOwners[name] = prefix
		}
	}
}

func rewriteSharedTableNames(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 16)
	plainStart := 0
	for i := 0; i < len(query); {
		switch query[i] {
		case '\'', '"':
			out.WriteString(rewritePlainTableNames(query[plainStart:i]))
			end := quotedEnd(query, i, query[i])
			out.WriteString(query[i:end])
			i = end
			plainStart = i
		case '-':
			if i+1 < len(query) && query[i+1] == '-' {
				out.WriteString(rewritePlainTableNames(query[plainStart:i]))
				end := strings.IndexByte(query[i:], '\n')
				if end < 0 {
					out.WriteString(query[i:])
					return out.String()
				}
				end += i + 1
				out.WriteString(query[i:end])
				i = end
				plainStart = i
			} else {
				i++
			}
		case '/':
			if i+1 < len(query) && query[i+1] == '*' {
				out.WriteString(rewritePlainTableNames(query[plainStart:i]))
				end := blockCommentEnd(query, i)
				out.WriteString(query[i:end])
				i = end
				plainStart = i
			} else {
				i++
			}
		case '$':
			if delimiter, ok := dollarQuoteDelimiter(query[i:]); ok {
				out.WriteString(rewritePlainTableNames(query[plainStart:i]))
				end := strings.Index(query[i+len(delimiter):], delimiter)
				if end < 0 {
					out.WriteString(query[i:])
					return out.String()
				}
				end += i + 2*len(delimiter)
				out.WriteString(query[i:end])
				i = end
				plainStart = i
			} else {
				i++
			}
		default:
			i++
		}
	}
	out.WriteString(rewritePlainTableNames(query[plainStart:]))
	return out.String()
}

func rewritePlainTableNames(query string) string {
	aliases := make(map[string]struct{})
	for _, match := range tableAliasPattern.FindAllStringSubmatch(query, -1) {
		if len(match) < 3 || match[2] == "" || isSQLKeyword(match[2]) {
			continue
		}
		aliases[strings.ToLower(match[2])] = struct{}{}
	}
	query = sqlTableReferencePattern.ReplaceAllStringFunc(query, func(reference string) string {
		parts := sqlTableReferencePattern.FindStringSubmatch(reference)
		return parts[1] + resolveTableName(DriverPostgres, strings.ToLower(parts[2]))
	})
	query = createIndexTablePattern.ReplaceAllStringFunc(query, func(reference string) string {
		parts := createIndexTablePattern.FindStringSubmatch(reference)
		return parts[1] + resolveTableName(DriverPostgres, strings.ToLower(parts[2]))
	})
	return tableQualifierPattern.ReplaceAllStringFunc(query, func(reference string) string {
		parts := tableQualifierPattern.FindStringSubmatch(reference)
		name := strings.ToLower(parts[1])
		if _, ok := aliases[name]; ok {
			return reference
		}
		resolved := resolveTableName(DriverPostgres, name)
		if resolved == strings.ToLower(parts[1]) {
			return reference
		}
		return strings.Replace(reference, parts[1], resolved, 1)
	})
}

func isSQLKeyword(value string) bool {
	switch strings.ToUpper(value) {
	case "AS", "CROSS", "EXCEPT", "FULL", "GROUP", "HAVING", "INNER", "INTERSECT", "JOIN", "LEFT", "LIMIT", "OFFSET", "ON", "ORDER", "OUTER", "RIGHT", "SET", "UNION", "WHERE":
		return true
	default:
		return false
	}
}
