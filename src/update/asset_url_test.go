package update

import "testing"

func TestValidReleaseAssetURL(t *testing.T) {
	tests := []struct {
		name    string
		apiBase string
		asset   string
		want    bool
	}{
		{name: "official github release", apiBase: defaultAPIBase, asset: "https://github.com/webappsgo/redxt/releases/download/v1/redxt-linux-amd64", want: true},
		{name: "official githubusercontent asset", apiBase: defaultAPIBase, asset: "https://objects.githubusercontent.com/assets/redxt", want: true},
		{name: "lookalike github hostname", apiBase: defaultAPIBase, asset: "https://github.com.attacker.invalid/redxt", want: false},
		{name: "plain http asset", apiBase: defaultAPIBase, asset: "http://github.com/redxt", want: false},
		{name: "asset credentials", apiBase: defaultAPIBase, asset: "https://user:secret@github.com/redxt", want: false},
		{name: "fragment", apiBase: defaultAPIBase, asset: "https://github.com/redxt#binary", want: false},
		{name: "loopback fixture", apiBase: "http://127.0.0.1:4321", asset: "http://127.0.0.1:4321/binary", want: true},
		{name: "loopback fixture rejects another host", apiBase: "http://127.0.0.1:4321", asset: "http://localhost:4321/binary", want: false},
		{name: "non-loopback api cannot allow http", apiBase: "http://192.0.2.1", asset: "http://192.0.2.1/binary", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validReleaseAssetURL(test.apiBase, test.asset); got != test.want {
				t.Fatalf("validReleaseAssetURL(%q, %q) = %v, want %v", test.apiBase, test.asset, got, test.want)
			}
		})
	}
}
