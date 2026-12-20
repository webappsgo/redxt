package handler

import (
	"context"
	"sort"
	"strings"

	mdns "github.com/miekg/dns"
	rextdns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/user"
)

type bindMigrationApplyZoneResult struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Status           string `json:"status"`
	Detail           string `json:"detail,omitempty"`
	ZoneID           int64  `json:"zone_id,omitempty"`
	RecordCount      int    `json:"record_count,omitempty"`
	VerificationName string `json:"verification_name,omitempty"`
	VerificationTXT  string `json:"verification_txt,omitempty"`
}

type bindMigrationApplyKeyResult struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Status    string `json:"status"`
}

type bindMigrationApplyReport struct {
	Zones    []bindMigrationApplyZoneResult `json:"zones"`
	Keys     []bindMigrationApplyKeyResult  `json:"keys"`
	Unmapped []rextdns.BINDConfigFinding    `json:"unmapped"`
}

type bindMigrationApplyPlan struct {
	index   int
	zone    service.ZoneInput
	records []service.RecordInput
	keys    map[string]bindMigrationApplyKey
}

type bindMigrationApplyKey struct {
	name         string
	algorithm    string
	secret       string
	grants       map[string]map[string]bool
	scopedGrants []service.TSIGGrant
}

func (h *Handler) applyBINDLiveMigration(ctx context.Context, orgID, actorID int64, access service.OrgAccess, input bindLiveMigrationInput, preview bindLiveMigrationReport) (bindMigrationApplyReport, error) {
	result := bindMigrationApplyReport{
		Zones:    make([]bindMigrationApplyZoneResult, len(preview.Zones)),
		Keys:     []bindMigrationApplyKeyResult{},
		Unmapped: preview.Configuration.Unmapped,
	}
	if len(preview.Zones) != len(preview.Configuration.Zones) {
		return result, service.ErrValidation
	}
	credentials, ambiguous := bindMigrationCredentials(input)
	zoneCounts := make(map[string]int)
	for _, configured := range preview.Configuration.Zones {
		zoneCounts[mdns.CanonicalName(configured.Name)]++
	}
	existingZones, err := h.svc.ListZones(ctx, orgID, actorID)
	if err != nil {
		return result, err
	}
	existingZoneNames := make(map[string]bool, len(existingZones))
	for _, zone := range existingZones {
		existingZoneNames[mdns.CanonicalName(zone.Name)] = true
	}
	plans := make([]bindMigrationApplyPlan, 0, len(preview.Zones))
	for index, configured := range preview.Configuration.Zones {
		result.Zones[index] = bindMigrationApplyZoneResult{Name: configured.Name, Kind: configured.Kind, Status: "skipped"}
		zoneResult := &result.Zones[index]
		live := preview.Zones[index]
		canonicalZone := mdns.CanonicalName(configured.Name)
		if zoneCounts[canonicalZone] != 1 {
			zoneResult.Detail = "duplicate zone declarations cannot be applied safely"
			continue
		}
		if existingZoneNames[canonicalZone] {
			zoneResult.Detail = "an organization zone with this name already exists"
			continue
		}
		if live.Transfer == nil {
			zoneResult.Detail = "no validated AXFR result is available"
			continue
		}
		if configured.HasUnsupportedDirective || configured.PermissiveTransfer || configured.Notify != "" ||
			!bindMigrationPolicySupported(configured.UpdateRules, configured.UpdateKeyNames) ||
			!bindMigrationPolicySupported(configured.UpdateForwardingRules, configured.UpdateForwardingKeyNames) {
			zoneResult.Detail = "zone authorization, update, NOTIFY, or other directives cannot be recreated safely"
			continue
		}
		notifyKeyName, notifyKeySupported := bindMigrationNotifyKey(configured.AlsoNotify, configured.AlsoNotifyKeyNames)
		if !notifyKeySupported {
			zoneResult.Detail = "per-target NOTIFY TSIG policies cannot be recreated safely"
			continue
		}
		plan := bindMigrationApplyPlan{index: index, keys: make(map[string]bindMigrationApplyKey)}
		masterKey := ""
		if configured.Kind == "primary" {
			zoneInput, records, parseErr := parseBindZone(configured.Name, []byte(live.Transfer.MasterFile), nil)
			if parseErr != nil {
				zoneResult.Detail = "transferred zone data could not be validated for import"
				continue
			}
			zoneInput.AlsoNotify = configured.AlsoNotify
			zoneInput.AllowTransfer = configured.TransferNetworks
			plan.zone, plan.records = zoneInput, records
		} else if configured.Kind == "secondary" {
			if len(configured.Primaries) == 0 || len(configured.PrimaryKeyNames) != len(configured.Primaries) {
				zoneResult.Detail = "secondary zones require explicit masters with aligned TSIG key names"
				continue
			}
			var consistent bool
			masterKey, consistent = bindMigrationSecondaryKey(configured.PrimaryKeyNames, input)
			if masterKey == "" || !consistent {
				zoneResult.Detail = "secondary masters use distinct or unavailable transfer credentials"
				continue
			}
			plan.zone = service.ZoneInput{
				Name: configured.Name, Kind: "secondary", Primaries: configured.Primaries,
				AlsoNotify: configured.AlsoNotify, AllowTransfer: configured.TransferNetworks,
			}
		} else {
			zoneResult.Detail = "zone role is unsupported"
			continue
		}
		valid := true
		addKey := func(name, action string) {
			canonical := mdns.CanonicalName(strings.TrimSpace(name))
			if canonical == "." || plan.keys[canonical].name != "" {
				if canonical != "." && action != "" {
					key := plan.keys[canonical]
					key.grants[canonicalZone][action] = true
					plan.keys[canonical] = key
				}
				return
			}
			credential, exists := credentials[canonical]
			if !exists || ambiguous[canonical] || credential.algorithm == "" || credential.secret == "" {
				valid = false
				return
			}
			key := bindMigrationApplyKey{name: name, algorithm: credential.algorithm, secret: credential.secret, grants: map[string]map[string]bool{canonicalZone: {}}}
			if action != "" {
				key.grants[canonicalZone][action] = true
			}
			plan.keys[canonical] = key
		}
		if configured.Kind == "secondary" {
			addKey(masterKey, "transfer")
		}
		addKey(notifyKeyName, "notify")
		for _, name := range configured.UpdateKeyNames {
			addKey(name, "update")
		}
		for _, name := range configured.UpdateForwardingKeyNames {
			addKey(name, "update")
		}
		for _, grant := range configured.UpdatePolicyGrants {
			addKey(grant.KeyName, "")
			canonical := mdns.CanonicalName(strings.TrimSpace(grant.KeyName))
			if key, exists := plan.keys[canonical]; exists {
				key.scopedGrants = append(key.scopedGrants, service.TSIGGrant{
					Zone: canonicalZone, Actions: []string{"update"}, Names: []string{grant.Name}, Types: append([]string(nil), grant.Types...),
				})
				plan.keys[canonical] = key
			}
		}
		for _, name := range configured.TransferKeyNames {
			addKey(name, "transfer")
		}
		if !valid {
			zoneResult.Detail = "a referenced TSIG credential is missing, ambiguous, or unsupported"
			continue
		}
		if len(plan.keys) > 0 && !access.Can(user.PermKeysManage) {
			zoneResult.Detail = "key-management permission is required to recreate this zone's TSIG policy"
			continue
		}
		plans = append(plans, plan)
	}

	keyDefinitions := make(map[string]bindMigrationApplyKey)
	conflictingKeys := make(map[string]bool)
	for _, plan := range plans {
		for canonical, candidate := range plan.keys {
			if previous, exists := keyDefinitions[canonical]; exists {
				if previous.name != candidate.name || previous.algorithm != candidate.algorithm || previous.secret != candidate.secret {
					conflictingKeys[canonical] = true
				}
				continue
			}
			keyDefinitions[canonical] = candidate
		}
	}
	for _, plan := range plans {
		for canonical := range plan.keys {
			if conflictingKeys[canonical] {
				result.Zones[plan.index].Detail = "the same TSIG key name has conflicting credentials across zone declarations"
				break
			}
		}
	}
	if len(keyDefinitions) > 0 {
		existingKeys, listErr := h.svc.TSIGKeys(ctx, orgID, actorID)
		if listErr != nil {
			return result, listErr
		}
		existing := make(map[string]bool, len(existingKeys))
		for _, key := range existingKeys {
			existing[mdns.CanonicalName(key.Name)] = true
		}
		for _, plan := range plans {
			for canonical := range plan.keys {
				if existing[canonical] {
					result.Zones[plan.index].Status = "skipped"
					result.Zones[plan.index].Detail = "a referenced TSIG key already exists and will not be overwritten"
				}
			}
		}
	}
	activePlans := plans[:0]
	for _, plan := range plans {
		if result.Zones[plan.index].Detail == "" {
			activePlans = append(activePlans, plan)
		}
	}
	plans = activePlans
	keys := make(map[string]bindMigrationApplyKey)
	for _, plan := range plans {
		for canonical, candidate := range plan.keys {
			key := keys[canonical]
			if key.name == "" {
				keys[canonical] = candidate
				continue
			}
			for zone, actions := range candidate.grants {
				if key.grants[zone] == nil {
					key.grants[zone] = make(map[string]bool)
				}
				for action := range actions {
					key.grants[zone][action] = true
				}
			}
			key.scopedGrants = append(key.scopedGrants, candidate.scopedGrants...)
			keys[canonical] = key
		}
	}

	keyResults := make(map[string]bool, len(keys))
	keyNames := make([]string, 0, len(keys))
	for canonical := range keys {
		keyNames = append(keyNames, canonical)
	}
	sort.Strings(keyNames)
	for _, canonical := range keyNames {
		key := keys[canonical]
		_, importErr := h.svc.ImportTSIGKey(ctx, orgID, actorID, key.name, key.algorithm, key.secret, bindMigrationTSIGGrants(key.grants, key.scopedGrants))
		status := "imported"
		if importErr != nil {
			status = "failed"
		}
		result.Keys = append(result.Keys, bindMigrationApplyKeyResult{Name: key.name, Algorithm: key.algorithm, Status: status})
		keyResults[canonical] = importErr == nil
	}
	for _, plan := range plans {
		zoneResult := &result.Zones[plan.index]
		if zoneResult.Detail != "" {
			continue
		}
		keysReady := true
		for keyName := range plan.keys {
			if !keyResults[keyName] {
				keysReady = false
				break
			}
		}
		if !keysReady {
			zoneResult.Status = "failed"
			zoneResult.Detail = "a required TSIG key could not be imported"
			continue
		}
		created, importErr := h.svc.ImportZone(ctx, orgID, actorID, plan.zone, plan.records)
		if importErr != nil {
			zoneResult.Status = "failed"
			zoneResult.Detail = "zone import failed validation or conflicted with existing data"
			continue
		}
		zoneResult.Status = "imported"
		zoneResult.ZoneID = created.ID
		zoneResult.RecordCount = len(plan.records)
		zoneResult.VerificationName = "_verify." + created.Name
		zoneResult.VerificationTXT = created.VerificationToken
	}
	return result, nil
}

func bindMigrationNotifyKey(targets, keyNames []string) (string, bool) {
	if len(keyNames) == 0 {
		return "", true
	}
	if len(keyNames) != len(targets) {
		return "", false
	}
	selected := ""
	keyless := false
	for _, name := range keyNames {
		canonical := mdns.CanonicalName(strings.TrimSpace(name))
		if canonical == "." {
			keyless = true
			continue
		}
		if selected != "" && selected != canonical {
			return "", false
		}
		selected = canonical
	}
	if selected != "" && keyless {
		return "", false
	}
	return selected, true
}

func bindMigrationPolicySupported(rules, keys []string) bool {
	if len(rules) == 0 {
		return true
	}
	if len(rules) == 1 && strings.EqualFold(strings.TrimSpace(rules[0]), "none") && len(keys) == 0 {
		return true
	}
	return len(keys) == len(rules) && len(keys) > 0
}

func bindMigrationCredentials(input bindLiveMigrationInput) (map[string]bindMigrationCredential, map[string]bool) {
	credentials := make(map[string]bindMigrationCredential)
	ambiguous := make(map[string]bool)
	_, _ = rextdns.AnalyzeBINDConfigWithCredentials([]byte(input.Configuration), func(name, algorithm, secret string) {
		canonical := mdns.CanonicalName(strings.TrimSpace(name))
		if _, exists := credentials[canonical]; exists {
			delete(credentials, canonical)
			ambiguous[canonical] = true
			return
		}
		if !ambiguous[canonical] {
			credentials[canonical] = bindMigrationCredential{algorithm: algorithm, secret: secret}
		}
	})
	requestName := mdns.CanonicalName(strings.TrimSpace(input.TSIGKeyName))
	if requestName != "." && input.TSIGSecret != "" && !ambiguous[requestName] {
		if _, exists := credentials[requestName]; !exists {
			credentials[requestName] = bindMigrationCredential{algorithm: input.TSIGAlgorithm, secret: input.TSIGSecret}
		}
	}
	return credentials, ambiguous
}

func bindMigrationSecondaryKey(names []string, input bindLiveMigrationInput) (string, bool) {
	var selected string
	empty := 0
	for _, name := range names {
		canonical := mdns.CanonicalName(strings.TrimSpace(name))
		if canonical == "." {
			empty++
			continue
		}
		if selected != "" && selected != canonical {
			return "", false
		}
		selected = canonical
	}
	if selected != "" && empty != 0 {
		return "", false
	}
	if selected == "" {
		selected = mdns.CanonicalName(strings.TrimSpace(input.TSIGKeyName))
	}
	return selected, selected != "."
}

func bindMigrationTSIGGrants(grantMap map[string]map[string]bool, scoped []service.TSIGGrant) []service.TSIGGrant {
	zones := make([]string, 0, len(grantMap))
	for zone := range grantMap {
		zones = append(zones, zone)
	}
	sort.Strings(zones)
	grants := make([]service.TSIGGrant, 0, len(zones))
	for _, zone := range zones {
		actions := make([]string, 0, len(grantMap[zone]))
		for action := range grantMap[zone] {
			actions = append(actions, action)
		}
		sort.Strings(actions)
		if len(actions) > 0 {
			grants = append(grants, service.TSIGGrant{Zone: zone, Actions: actions})
		}
	}
	grants = append(grants, scoped...)
	return grants
}
