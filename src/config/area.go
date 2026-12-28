package config

import (
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// migrateLegacyConfigYAMLCore applies legacy renames after alias conflicts
// have been removed from the runtime copy. Canonical values take precedence.
func migrateLegacyConfigYAMLCore(data []byte) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return data, false, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data, false, nil
	}
	root := document.Content[0]
	server, _, hasServer := mappingValue(root, "server")
	if hasServer && server.Kind != yaml.MappingNode {
		return data, false, nil
	}
	var current *yaml.Node
	if hasServer {
		current, _, _ = mappingValue(server, "csrf")
	}
	var legacy *yaml.Node
	changed := false
	if hasServer {
		changed = migrateLegacyMetrics(root, server) || changed
		if logs, _, ok := mappingValue(server, "logs"); ok && logs.Kind == yaml.MappingNode {
			changed = migrateLegacyLoki(root, logs) || changed
		}
		if logs, _, ok := mappingValue(server, "logging"); ok && logs.Kind == yaml.MappingNode {
			changed = migrateLegacyLoki(root, logs) || changed
		}
		changed = migrateLegacyRateLimit(root, server) || changed
		changed = migrateLegacyRequestLimits(root, server) || changed
		if address, index, ok := mappingValue(server, "address"); ok {
			removeMappingEntry(server, index)
			changed = true
			if _, _, hasListen := mappingValue(server, "listen"); !hasListen {
				setMappingValue(server, "listen", cloneYAMLNode(address))
			}
		}
		if httpsPort, index, ok := mappingValue(server, "https_port"); ok {
			removeMappingEntry(server, index)
			changed = true
			if mainPort, _, hasPort := mappingValue(server, "port"); hasPort && mainPort.Kind == yaml.ScalarNode {
				fields := strings.Split(mainPort.Value, ",")
				if len(fields) == 1 {
					portValue, portErr := strconv.Atoi(strings.TrimSpace(mainPort.Value))
					sslValue, sslErr := strconv.Atoi(strings.TrimSpace(httpsPort.Value))
					if portErr == nil && sslErr == nil && portValue >= 1 && portValue <= 65535 && sslValue >= 1 && sslValue <= 65535 {
						mainPort.Value = strconv.Itoa(portValue) + "," + strconv.Itoa(sslValue)
						mainPort.Tag = "!!str"
						mainPort.Style = yaml.DoubleQuotedStyle
					}
				}
			}
		}
		if port, _, ok := mappingValue(server, "port"); ok && port.Kind == yaml.ScalarNode && port.Tag == "!!str" {
			fields := strings.Split(port.Value, ",")
			if len(fields) == 2 {
				httpPort, httpErr := strconv.Atoi(strings.TrimSpace(fields[0]))
				httpsPort, httpsErr := strconv.Atoi(strings.TrimSpace(fields[1]))
				if httpErr == nil && httpsErr == nil && httpPort >= 1 && httpPort <= 65535 && httpsPort >= 1 && httpsPort <= 65535 {
					port.Value = strconv.Itoa(httpPort)
					port.Tag = "!!int"
					port.Style = 0
					ssl := ensureYAMLMap(server, "ssl")
					if _, _, hasSSLPort := mappingValue(ssl, "port"); !hasSSLPort {
						setMappingValue(ssl, "port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(httpsPort)})
					}
					changed = true
				}
			}
		}
	}
	if logs, index, ok := mappingValue(root, "logs"); ok && logs.Kind == yaml.MappingNode {
		if migrateLegacyLoki(root, logs) {
			changed = true
		}
		if len(logs.Content) == 0 {
			removeMappingEntry(root, index)
			changed = true
		}
	}
	if hasServer {
		if web, _, ok := mappingValue(server, "web"); ok && web.Kind == yaml.MappingNode {
			if csrf, index, ok := mappingValue(web, "csrf"); ok {
				if legacy == nil {
					legacy = csrf
				}
				removeMappingEntry(web, index)
				changed = true
				if len(web.Content) == 0 {
					_, index, _ := mappingValue(server, "web")
					removeMappingEntry(server, index)
				}
			}
		}
		if security, _, ok := mappingValue(server, "security"); ok && security.Kind == yaml.MappingNode {
			if csrf, index, ok := mappingValue(security, "csrf"); ok {
				if legacy == nil {
					legacy = csrf
				}
				removeMappingEntry(security, index)
				changed = true
			}
		}
	}
	if web, _, ok := mappingValue(root, "web"); ok && web.Kind == yaml.MappingNode {
		if csrf, index, ok := mappingValue(web, "csrf"); ok {
			if legacy == nil {
				legacy = csrf
			}
			removeMappingEntry(web, index)
			changed = true
		}
		if hsts, _, ok := mappingValue(web, "hsts"); ok && hsts.Kind == yaml.MappingNode {
			if normalizeLegacyHSTS(hsts) {
				setMappingValue(web, "hsts", hsts)
				changed = true
			}
		}
	}
	if hasServer {
		if legacyWeb, index, ok := mappingValue(server, "web"); ok && legacyWeb.Kind == yaml.MappingNode {
			removeMappingEntry(server, index)
			if hsts, _, hasHSTS := mappingValue(legacyWeb, "hsts"); hasHSTS && hsts.Kind == yaml.MappingNode {
				normalizeLegacyHSTS(hsts)
			}
			if currentWeb, _, currentOK := mappingValue(root, "web"); currentOK && currentWeb.Kind == yaml.MappingNode {
				setMappingValue(root, "web", mergeYAMLMaps(legacyWeb, currentWeb))
			} else {
				setMappingValue(root, "web", cloneYAMLNode(legacyWeb))
			}
			changed = true
		}
		if security, _, ok := mappingValue(server, "security"); ok && security.Kind == yaml.MappingNode {
			if hsts, index, hasHSTS := mappingValue(security, "hsts"); hasHSTS {
				removeMappingEntry(security, index)
				if hsts.Kind == yaml.MappingNode {
					normalizeLegacyHSTS(hsts)
					mergeWebHSTS(root, hsts)
				}
				changed = true
			}
		}
		if securityHeaders, index, ok := mappingValue(server, "security_headers"); ok {
			removeMappingEntry(server, index)
			legacyHSTS := emptyYAMLMap()
			if securityHeaders.Kind == yaml.MappingNode {
				if enabled, _, hasEnabled := mappingValue(securityHeaders, "hsts"); hasEnabled {
					setMappingValue(legacyHSTS, "enabled", cloneYAMLNode(enabled))
				}
				if maxAge, _, hasMaxAge := mappingValue(securityHeaders, "hsts_max_age"); hasMaxAge {
					setMappingValue(legacyHSTS, "max_age_seconds", cloneYAMLNode(maxAge))
				}
			}
			if len(legacyHSTS.Content) > 0 {
				mergeWebHSTS(root, legacyHSTS)
			}
			changed = true
		}
		if admin, index, ok := mappingValue(server, "admin"); ok {
			if admin.Kind == yaml.MappingNode {
				if email, _, hasEmail := mappingValue(admin, "email"); hasEmail {
					if _, exists := yamlPathValue(server, []string{"contact", "admin", "email"}); !exists {
						setYAMLPath(server, []string{"contact", "admin", "email"}, cloneYAMLNode(email))
					}
				}
				if adminPath, _, hasPath := mappingValue(admin, "path"); hasPath {
					if _, _, exists := mappingValue(server, "admin_path"); !exists {
						setMappingValue(server, "admin_path", cloneYAMLNode(adminPath))
					}
				}
				for fieldIndex := 0; fieldIndex+1 < len(admin.Content); {
					switch admin.Content[fieldIndex].Value {
					case "email", "path", "password", "token", "username", "two_factor":
						removeMappingEntry(admin, fieldIndex)
					default:
						fieldIndex += 2
					}
				}
				if len(admin.Content) == 0 {
					removeMappingEntry(server, index)
				}
			} else {
				removeMappingEntry(server, index)
			}
			changed = true
		}
	}
	if !hasServer {
		if _, _, hasDatabase := mappingValue(root, "database"); hasDatabase {
			server = emptyYAMLMap()
			setMappingValue(root, "server", server)
			hasServer = true
		}
	}
	if hasServer {
		if logs, index, ok := mappingValue(server, "logs"); ok {
			removeMappingEntry(server, index)
			mergeLogSection(root, normalizeLegacyLogs(logs))
			changed = true
		}
		if logging, index, ok := mappingValue(server, "logging"); ok {
			removeMappingEntry(server, index)
			mergeLogSection(root, normalizeLegacyLogs(logging))
			changed = true
		}
		if schedule, index, ok := mappingValue(server, "schedule"); ok {
			removeMappingEntry(server, index)
			if schedule.Kind == yaml.MappingNode {
				legacyScheduler := cloneYAMLNode(schedule)
				for taskIndex := 0; taskIndex+1 < len(legacyScheduler.Content); {
					key := legacyScheduler.Content[taskIndex].Value
					if key == "enabled" || (key != "timezone" && key != "catch_up_window" && legacyScheduler.Content[taskIndex+1].Kind != yaml.MappingNode) {
						removeMappingEntry(legacyScheduler, taskIndex)
						continue
					}
					taskIndex += 2
				}
				scheduler, _, hasScheduler := mappingValue(server, "scheduler")
				if !hasScheduler || scheduler.Kind != yaml.MappingNode {
					scheduler = emptyYAMLMap()
				}
				setMappingValue(server, "scheduler", mergeYAMLMaps(legacyScheduler, scheduler))
			}
			changed = true
		}
		if database, index, ok := mappingValue(root, "database"); ok && database.Kind == yaml.MappingNode {
			removeMappingEntry(root, index)
			legacyDB := normalizeLegacyDatabase(database)
			serverDB, _, hasServerDB := mappingValue(server, "database")
			if !hasServerDB || serverDB.Kind != yaml.MappingNode {
				serverDB = emptyYAMLMap()
			}
			setMappingValue(server, "database", mergeYAMLMaps(legacyDB, serverDB))
			changed = true
		}
		if serverDB, _, ok := mappingValue(server, "database"); ok && serverDB.Kind == yaml.MappingNode {
			if legacyType, index, hasType := mappingValue(serverDB, "type"); hasType {
				removeMappingEntry(serverDB, index)
				if _, _, hasDriver := mappingValue(serverDB, "driver"); !hasDriver {
					setMappingValue(serverDB, "driver", cloneYAMLNode(legacyType))
				}
				changed = true
			}
		}
		if scheduler, _, ok := mappingValue(server, "scheduler"); ok && scheduler.Kind == yaml.MappingNode {
			if sanitizeLegacyScheduler(scheduler) {
				changed = true
			}
		}
	}
	for _, path := range [][]string{
		{"web", "llms", "enabled"},
		{"server", "privacy", "content"},
		{"server", "mcp"},
		{"server", "rate_limit", "enabled"},
		{"server", "rate_limit", "requests"},
		{"server", "rate_limit", "window"},
		{"server", "scheduler", "enabled"},
		{"server", "maintenance_mode"},
		{"server", "i18n", "auto_detect"},
		{"server", "i18n", "rtl_languages"},
		{"server", "i18n", "show_selector"},
		{"server", "i18n", "translations_dir"},
		{"server", "geoip", "dir"},
		{"server", "geoip", "databases"},
		{"server", "geoip", "country_mode"},
		{"server", "database", "sqlite"},
		{"server", "metrics", "endpoint"},
		{"server", "notifications", "email_enabled"},
		{"server", "notifications", "webhook_enabled"},
		{"server", "secret_key"},
		{"web", "permissions_policy"},
		{"web", "honor_dnt"},
		{"web", "robots", "ai_bots"},
	} {
		if removeYAMLPath(root, path) {
			changed = true
		}
	}
	if !changed {
		return data, false, nil
	}
	if hasServer && current == nil && legacy != nil {
		server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "csrf"}, legacy)
	} else if !hasServer && legacy != nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "csrf"}, legacy)
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	migrated, err := yaml.Marshal(&document)
	return migrated, true, err
}

func migrateLegacyMetrics(root, server *yaml.Node) bool {
	legacy, legacyIndex, ok := mappingValue(server, "metrics")
	if !ok || legacy.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	current, _, ok := mappingValue(root, "metrics")
	if !ok || current.Kind != yaml.MappingNode {
		current = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(root, "metrics", current)
	}
	for _, name := range []string{"enabled", "root", "include_system", "include_runtime", "duration_buckets", "size_buckets"} {
		changed = moveYAMLKey(legacy, current, name, name) || changed
	}
	if auth, _, exists := mappingValue(legacy, "auth"); exists && auth.Kind == yaml.MappingNode {
		changed = moveYAMLKey(auth, current, "allow_unauthenticated", "allow_unauthenticated") || changed
		if tokens, _, hasTokens := mappingValue(auth, "tokens"); hasTokens && tokens.Kind == yaml.MappingNode {
			if _, _, present := mappingValue(tokens, "prometheus"); present {
				changed = moveYAMLKey(tokens, ensureYAMLMap(current, "prometheus"), "prometheus", "token") || changed
			}
			if _, _, present := mappingValue(tokens, "grafana"); present {
				changed = moveYAMLKey(tokens, ensureYAMLMap(current, "grafana"), "grafana", "token") || changed
			}
			if _, _, present := mappingValue(tokens, "loki"); present {
				loki := ensureYAMLMap(current, "loki")
				changed = moveYAMLKey(tokens, ensureYAMLMap(loki, "token"), "loki", "pull") || changed
			}
			if len(tokens.Content) == 0 {
				if _, tokenIndex, present := mappingValue(auth, "tokens"); present {
					removeMappingEntry(auth, tokenIndex)
					changed = true
				}
			}
		}
		if len(auth.Content) == 0 {
			if _, index, present := mappingValue(legacy, "auth"); present {
				removeMappingEntry(legacy, index)
			}
		}
	}
	if loki, index, exists := mappingValue(legacy, "loki"); exists {
		removeMappingEntry(legacy, index)
		if loki.Kind == yaml.MappingNode {
			for _, key := range []string{"max_entries", "max_age"} {
				if _, fieldIndex, found := mappingValue(loki, key); found {
					removeMappingEntry(loki, fieldIndex)
					changed = true
				}
			}
		}
	}
	if len(legacy.Content) == 0 {
		removeMappingEntry(server, legacyIndex)
		changed = true
	}
	return changed
}

func moveYAMLKey(source, target *yaml.Node, sourceKey, targetKey string) bool {
	value, index, ok := mappingValue(source, sourceKey)
	if !ok {
		return false
	}
	removeMappingEntry(source, index)
	if _, _, exists := mappingValue(target, targetKey); !exists {
		setMappingValue(target, targetKey, cloneYAMLNode(value))
	}
	return true
}

func migrateLegacyLoki(root, oldLogs *yaml.Node) bool {
	oldLoki, _, ok := mappingValue(oldLogs, "loki")
	if !ok || oldLoki.Kind != yaml.MappingNode {
		return false
	}
	metrics := ensureYAMLMap(root, "metrics")
	loki := ensureYAMLMap(metrics, "loki")
	changed := false
	for _, key := range []string{"enabled", "debug", "environment", "username", "password"} {
		changed = moveYAMLKey(oldLoki, loki, key, key) || changed
	}
	changed = moveYAMLKey(oldLoki, loki, "url", "url") || changed
	changed = moveYAMLKey(oldLoki, loki, "push_url", "url") || changed
	changed = moveYAMLKey(oldLoki, loki, "tenant", "tenant") || changed
	changed = moveYAMLKey(oldLoki, loki, "tenant_id", "tenant") || changed
	token := ensureYAMLMap(loki, "token")
	changed = moveYAMLKey(oldLoki, token, "auth_bearer_token", "push") || changed
	if len(oldLoki.Content) == 0 {
		if _, index, exists := mappingValue(oldLogs, "loki"); exists {
			removeMappingEntry(oldLogs, index)
		}
	}
	return changed
}

func migrateLegacyRateLimit(root, server *yaml.Node) bool {
	legacy, index, ok := mappingValue(server, "rate_limit")
	if !ok || legacy.Kind != yaml.MappingNode {
		return false
	}
	removeMappingEntry(server, index)
	legacy = normalizeLegacyRateLimit(legacy)
	if current, _, exists := mappingValue(root, "limit"); exists && current.Kind == yaml.MappingNode {
		setMappingValue(root, "limit", mergeYAMLMaps(legacy, current))
	} else {
		setMappingValue(root, "limit", legacy)
	}
	return true
}

func migrateLegacyRequestLimits(root, server *yaml.Node) bool {
	legacy, index, ok := mappingValue(server, "limits")
	if !ok || legacy.Kind != yaml.MappingNode {
		return false
	}
	removeMappingEntry(server, index)
	legacy = normalizeLegacyRequestLimits(legacy)
	if current, _, exists := mappingValue(root, "limit"); exists && current.Kind == yaml.MappingNode {
		setMappingValue(root, "limit", mergeYAMLMaps(legacy, current))
	} else {
		setMappingValue(root, "limit", legacy)
	}
	return true
}

func normalizeLimitWindow(node *yaml.Node) {
	if node == nil || node.Kind != yaml.ScalarNode {
		return
	}
	if node.Tag == "!!int" {
		return
	}
	duration, err := time.ParseDuration(strings.TrimSpace(node.Value))
	if err != nil || duration <= 0 || duration%time.Second != 0 {
		return
	}
	node.Value = strconv.FormatInt(int64(duration/time.Second), 10)
	node.Tag = "!!int"
	node.Style = 0
}

func sanitizeLegacyScheduler(scheduler *yaml.Node) bool {
	changed := false
	if _, index, ok := mappingValue(scheduler, "enabled"); ok {
		removeMappingEntry(scheduler, index)
		changed = true
	}
	tasks, _, ok := mappingValue(scheduler, "tasks")
	if !ok || tasks.Kind != yaml.MappingNode {
		return changed
	}
	allowed := map[string]bool{"enabled": true, "schedule": true, "retry_on_fail": true, "retry_delay": true, "timeout": true}
	for taskIndex := 0; taskIndex+1 < len(tasks.Content); {
		task := tasks.Content[taskIndex+1]
		if task.Kind != yaml.MappingNode {
			removeMappingEntry(tasks, taskIndex)
			changed = true
			continue
		}
		for keyIndex := 0; keyIndex+1 < len(task.Content); {
			if !allowed[task.Content[keyIndex].Value] {
				removeMappingEntry(task, keyIndex)
				changed = true
				continue
			}
			keyIndex += 2
		}
		taskIndex += 2
	}
	changed = pruneDefaultSchedulerTasks(scheduler) || changed
	return changed
}

func normalizeLegacyDatabase(database *yaml.Node) *yaml.Node {
	legacy := cloneYAMLNode(database)
	if primary, index, ok := mappingValue(legacy, "primary"); ok && primary.Kind == yaml.MappingNode {
		removeMappingEntry(legacy, index)
		legacy = mergeYAMLMaps(primary, legacy)
	}
	if typeValue, index, ok := mappingValue(legacy, "type"); ok {
		removeMappingEntry(legacy, index)
		if _, _, hasDriver := mappingValue(legacy, "driver"); !hasDriver {
			setMappingValue(legacy, "driver", cloneYAMLNode(typeValue))
		}
	}
	return legacy
}

func yamlPathValue(root *yaml.Node, path []string) (*yaml.Node, bool) {
	current := root
	for _, part := range path {
		if current == nil || current.Kind != yaml.MappingNode {
			return nil, false
		}
		value, _, ok := mappingValue(current, part)
		if !ok {
			return nil, false
		}
		current = value
	}
	return current, true
}

func normalizeLegacyHSTS(hsts *yaml.Node) bool {
	if legacyAge, index, ok := mappingValue(hsts, "max_age"); ok {
		removeMappingEntry(hsts, index)
		if _, _, hasCanonical := mappingValue(hsts, "max_age_seconds"); !hasCanonical {
			setMappingValue(hsts, "max_age_seconds", cloneYAMLNode(legacyAge))
		}
		return true
	}
	return false
}

func mergeWebHSTS(root, incoming *yaml.Node) {
	web := ensureYAMLMap(root, "web")
	current, _, ok := mappingValue(web, "hsts")
	if !ok || current.Kind != yaml.MappingNode {
		current = emptyYAMLMap()
	}
	setMappingValue(web, "hsts", mergeYAMLMaps(incoming, current))
}

func normalizeLegacyLogs(input *yaml.Node) *yaml.Node {
	if input == nil || input.Kind != yaml.MappingNode {
		return emptyYAMLMap()
	}
	logs := cloneYAMLNode(input)
	if accessFormat, index, ok := mappingValue(logs, "access_format"); ok {
		removeMappingEntry(logs, index)
		if _, exists := yamlPathValue(logs, []string{"access", "type"}); !exists {
			setYAMLPath(logs, []string{"access", "type"}, cloneYAMLNode(accessFormat))
		}
	}
	normalizeLegacyLogFields(logs)
	return logs
}

func normalizeLegacyLogFields(node *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); {
		key, value := node.Content[index], node.Content[index+1]
		switch key.Value {
		case "format", "filename":
			newName := "type"
			if key.Value == "filename" {
				newName = "file"
			}
			removeMappingEntry(node, index)
			if _, _, exists := mappingValue(node, newName); !exists {
				setMappingValue(node, newName, cloneYAMLNode(value))
			}
		case "access_format":
			removeMappingEntry(node, index)
			access := ensureYAMLMap(node, "access")
			if _, _, exists := mappingValue(access, "type"); !exists {
				setMappingValue(access, "type", cloneYAMLNode(value))
			}
		default:
			if value.Kind == yaml.MappingNode {
				normalizeLegacyLogFields(value)
			}
			index += 2
		}
	}
}

func mergeLogSection(root, legacy *yaml.Node) {
	current, _, ok := mappingValue(root, "log")
	if !ok || current.Kind != yaml.MappingNode {
		current = emptyYAMLMap()
	}
	setMappingValue(root, "log", mergeYAMLMaps(legacy, current))
}
