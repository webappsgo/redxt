package config

import "testing"

func TestValidateDNSDnstapSocket(t *testing.T) {
	for _, test := range []struct {
		value string
		want  string
		valid bool
	}{
		{value: "dnstap.sock", want: "dnstap.sock", valid: true},
		{value: " dns.sock ", want: "dns.sock", valid: true},
		{value: "", valid: false},
		{value: ".", valid: false},
		{value: "..", valid: false},
		{value: "../dnstap.sock", valid: false},
		{value: "/tmp/dnstap.sock", valid: false},
		{value: `nested\\dnstap.sock`, valid: false},
	} {
		got, err := ValidateDNSDnstapSocket(test.value)
		if (err == nil) != test.valid || got != test.want {
			t.Errorf("ValidateDNSDnstapSocket(%q) = %q, %v; want %q, valid=%v", test.value, got, err, test.want, test.valid)
		}
	}
}
