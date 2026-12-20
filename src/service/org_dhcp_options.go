package service

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"

	"github.com/webappsgo/redxt/src/dhcpv6"
)

type orgDHCPOption struct {
	code uint16
	data []byte
}

func decodeOrgDHCPClientOptions(raw json.RawMessage, family string) ([]orgDHCPOption, error) {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	encoded, err := decodeOrgDHCPOptionObject(raw)
	if err != nil {
		return nil, validationError("client_options must be an object of numeric option codes and base64 data")
	}
	options := make([]orgDHCPOption, 0, len(encoded))
	for key, value := range encoded {
		code, err := strconv.ParseUint(key, 10, 16)
		if err != nil || strconv.FormatUint(code, 10) != key || !validOrgDHCPOptionCode(family, uint16(code)) {
			return nil, validationError(fmt.Sprintf("client_options contains an unsupported or server-managed %s option code", family))
		}
		var dataText string
		value = bytes.TrimSpace(value)
		if len(value) == 0 || value[0] != '"' || json.Unmarshal(value, &dataText) != nil {
			return nil, validationError("client_options values must be standard-base64 strings")
		}
		data, err := base64.StdEncoding.Strict().DecodeString(dataText)
		if err != nil || len(data) > maxOrgDHCPJSONBytes*3/4 {
			return nil, validationError("client_options values must contain bounded standard-base64 wire data")
		}
		options = append(options, orgDHCPOption{code: uint16(code), data: data})
	}
	sort.Slice(options, func(i, j int) bool { return options[i].code < options[j].code })
	return options, nil
}

func decodeOrgDHCPOptionObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	delimiter, ok := token.(json.Delim)
	if err != nil || !ok || delimiter != '{' {
		return nil, fmt.Errorf("expected JSON object")
	}
	values := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("invalid JSON object key")
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate JSON object key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		values[key] = value
	}
	token, err = decoder.Token()
	delimiter, ok = token.(json.Delim)
	if err != nil || !ok || delimiter != '}' {
		return nil, fmt.Errorf("unterminated JSON object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}
	return values, nil
}

func validOrgDHCPOptionCode(family string, code uint16) bool {
	switch family {
	case "ipv4":
		if code > 254 {
			return false
		}
		switch code {
		case 0, 1, 50, 51, 52, 53, 54, 61, 67, 81, 82, 93:
			return false
		default:
			return true
		}
	case "ipv6":
		switch code {
		case 0, 1, 2, 3, 4, 5, 6, 9, 13, 18, 25, 26, 39, 59, 60, 61:
			return false
		default:
			return true
		}
	default:
		return false
	}
}

func validateOrgDHCPClientOptions(raw json.RawMessage, family string) error {
	_, err := decodeOrgDHCPClientOptions(raw, family)
	return err
}

func appendOrgDHCPv4ClientOptions(destination map[byte][]byte, options []orgDHCPOption) {
	for _, option := range options {
		destination[byte(option.code)] = append([]byte(nil), option.data...)
	}
}

func appendOrgDHCPv6ClientOptions(destination *[]dhcpv6.Option, options []orgDHCPOption) {
	for _, option := range options {
		*destination = append(*destination, dhcpv6.Option{Code: option.code, Data: append([]byte(nil), option.data...)})
	}
}
