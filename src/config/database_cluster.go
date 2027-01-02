package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// DBClusterSettings contains remote database members in spec order.
type DBClusterSettings []DatabaseClusterMember

// DatabaseClusterMember describes one remote database under its canonical key.
type DatabaseClusterMember struct {
	Key      string
	Type     string
	Database Database
	TLS      DatabaseTLSSettings
	Sync     bool
}

type databaseClusterMemberYAML struct {
	URL      string              `yaml:"url,omitempty"`
	Host     string              `yaml:"host,omitempty"`
	Port     int                 `yaml:"port,omitempty"`
	Name     string              `yaml:"name,omitempty"`
	User     string              `yaml:"user,omitempty"`
	Password string              `yaml:"password,omitempty"`
	Token    string              `yaml:"token,omitempty"`
	TLS      DatabaseTLSSettings `yaml:"tls,omitempty"`
	Sync     *bool               `yaml:"sync,omitempty"`
}

// UnmarshalYAML accepts numbered and unnumbered canonical db.cluster members.
func (members *DBClusterSettings) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("db.cluster must be a mapping")
	}
	type parsedMember struct {
		member  DatabaseClusterMember
		number  int
		ordinal int
	}
	parsed := make([]parsedMember, 0, len(node.Content)/2)
	seenType := make(map[string]map[bool]bool)
	seenMember := make(map[string]struct{})
	seenNumbers := make(map[int]struct{})
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		value := node.Content[index+1]
		number, numberErr := strconv.Atoi(key)
		memberType := key
		if numberErr == nil {
			if number <= 0 || value.Kind != yaml.MappingNode || len(value.Content) != 2 {
				return fmt.Errorf("db.cluster.%s must contain exactly one database type", key)
			}
			if _, exists := seenNumbers[number]; exists {
				return fmt.Errorf("db.cluster repeats member number %s", key)
			}
			seenNumbers[number] = struct{}{}
			memberType = value.Content[0].Value
			value = value.Content[1]
		}
		normalized := NormalizeDatabaseDriver(memberType)
		if normalized != "postgres" && normalized != "mysql" && normalized != "mssql" && normalized != "libsql" {
			return fmt.Errorf("db.cluster.%s has unsupported database type", key)
		}
		if seenType[normalized] == nil {
			seenType[normalized] = make(map[bool]bool)
		}
		numbered := numberErr == nil
		if numbered {
			if seenType[normalized][false] {
				return fmt.Errorf("db.cluster %s members must all be numbered", normalized)
			}
		} else if len(seenType[normalized]) != 0 {
			return fmt.Errorf("db.cluster %s members must all be numbered", normalized)
		}
		memberIdentity := normalized
		if numbered {
			memberIdentity = key + "." + normalized
		}
		if _, exists := seenMember[memberIdentity]; exists {
			return fmt.Errorf("db.cluster repeats member %s", memberIdentity)
		}
		seenMember[memberIdentity] = struct{}{}
		seenType[normalized][numbered] = true
		var values databaseClusterMemberYAML
		if err := value.Decode(&values); err != nil {
			return fmt.Errorf("db.cluster.%s: %w", key, err)
		}
		syncEnabled := true
		if values.Sync != nil {
			syncEnabled = *values.Sync
		}
		settings := DefaultConfig().Server.Database
		settings.Type = normalized
		settings.URL = values.URL
		settings.Host = values.Host
		settings.Port = values.Port
		settings.Name = values.Name
		settings.User = values.User
		settings.Password = values.Password
		settings.Token = values.Token
		settings.SSLMode = values.TLS.Mode
		settings.SSLCA = values.TLS.CA
		settings.SSLCert = values.TLS.Cert
		settings.SSLKey = values.TLS.Key
		identity := normalized
		keyType := strings.ToLower(memberType)
		if numbered {
			identity = key + "." + keyType
		} else {
			identity = keyType
		}
		parsed = append(parsed, parsedMember{
			member:  DatabaseClusterMember{Key: identity, Type: normalized, Database: settings, TLS: values.TLS, Sync: syncEnabled},
			number:  number,
			ordinal: index / 2,
		})
	}
	sort.SliceStable(parsed, func(i, j int) bool {
		leftNumbered, rightNumbered := parsed[i].number > 0, parsed[j].number > 0
		if leftNumbered != rightNumbered {
			return leftNumbered
		}
		if leftNumbered && parsed[i].number != parsed[j].number {
			return parsed[i].number < parsed[j].number
		}
		return parsed[i].ordinal < parsed[j].ordinal
	})
	result := make(DBClusterSettings, 0, len(parsed))
	for _, entry := range parsed {
		result = append(result, entry.member)
	}
	*members = result
	return nil
}

// MarshalYAML retains the canonical keyed form and source ordering.
func (members DBClusterSettings) MarshalYAML() (any, error) {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, member := range members {
		parts := strings.Split(member.Key, ".")
		keyType := parts[len(parts)-1]
		values := databaseClusterMemberYAML{
			URL: member.Database.URL, Host: member.Database.Host, Port: member.Database.Port,
			Name: member.Database.Name, User: member.Database.User, Password: member.Database.Password,
			Token: member.Database.Token, TLS: member.TLS, Sync: &member.Sync,
		}
		encoded, err := yaml.Marshal(values)
		if err != nil {
			return nil, err
		}
		var document yaml.Node
		if err := yaml.Unmarshal(encoded, &document); err != nil || len(document.Content) == 0 {
			return nil, fmt.Errorf("config: encode database cluster member")
		}
		memberNode := document.Content[0]
		if strings.Contains(member.Key, ".") {
			numberNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: parts[0]}
			typeNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: keyType}
			wrapper := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{typeNode, memberNode}}
			root.Content = append(root.Content, numberNode, wrapper)
		} else {
			keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: keyType}
			root.Content = append(root.Content, keyNode, memberNode)
		}
	}
	return root, nil
}

// Connection returns the connection settings for a cluster member.
func (member DatabaseClusterMember) Connection() Database {
	return member.Database
}

func mergeDatabaseClusterSettings(current, incoming DBClusterSettings, node *yaml.Node) DBClusterSettings {
	merged := append(DBClusterSettings(nil), current...)
	indexByKey := make(map[string]int, len(merged))
	for index, member := range merged {
		indexByKey[member.Key] = index
	}
	for _, candidate := range incoming {
		memberNode := databaseClusterMemberNode(node, candidate.Key)
		index, exists := indexByKey[candidate.Key]
		if !exists {
			indexByKey[candidate.Key] = len(merged)
			merged = append(merged, candidate)
			continue
		}
		member := merged[index]
		if memberNode == nil || memberNode.Kind != yaml.MappingNode {
			continue
		}
		for keyIndex := 0; keyIndex+1 < len(memberNode.Content); keyIndex += 2 {
			key, value := memberNode.Content[keyIndex].Value, memberNode.Content[keyIndex+1]
			switch key {
			case "url":
				_ = value.Decode(&member.Database.URL)
			case "host":
				_ = value.Decode(&member.Database.Host)
			case "port":
				_ = value.Decode(&member.Database.Port)
			case "name":
				_ = value.Decode(&member.Database.Name)
			case "user":
				_ = value.Decode(&member.Database.User)
			case "password":
				_ = value.Decode(&member.Database.Password)
			case "token":
				_ = value.Decode(&member.Database.Token)
			case "sync":
				_ = value.Decode(&member.Sync)
			case "tls":
				if value.Kind == yaml.MappingNode {
					for tlsIndex := 0; tlsIndex+1 < len(value.Content); tlsIndex += 2 {
						tlsKey, tlsValue := value.Content[tlsIndex].Value, value.Content[tlsIndex+1]
						switch tlsKey {
						case "mode":
							_ = tlsValue.Decode(&member.TLS.Mode)
						case "ca":
							_ = tlsValue.Decode(&member.TLS.CA)
						case "cert":
							_ = tlsValue.Decode(&member.TLS.Cert)
						case "key":
							_ = tlsValue.Decode(&member.TLS.Key)
						}
					}
				}
			}
		}
		member.Database.SSLMode = member.TLS.Mode
		member.Database.SSLCA = member.TLS.CA
		member.Database.SSLCert = member.TLS.Cert
		member.Database.SSLKey = member.TLS.Key
		merged[index] = member
	}
	sort.SliceStable(merged, func(i, j int) bool {
		left, leftErr := strconv.Atoi(strings.SplitN(merged[i].Key, ".", 2)[0])
		right, rightErr := strconv.Atoi(strings.SplitN(merged[j].Key, ".", 2)[0])
		if leftErr == nil && rightErr == nil {
			return left < right
		}
		if leftErr == nil {
			return true
		}
		return false
	})
	return merged
}

func databaseClusterMemberNode(root *yaml.Node, identity string) *yaml.Node {
	parts := strings.Split(identity, ".")
	current := root
	for _, part := range parts {
		if current == nil || current.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for index := 0; index+1 < len(current.Content); index += 2 {
			if current.Content[index].Value == part {
				next = current.Content[index+1]
				break
			}
		}
		current = next
	}
	return current
}
