package dbmodels // import "github.com/alterway/sshportal/pkg/dbmodels"

import (
	"strings"
	"testing"
)

func TestHostRemovePassword(t *testing.T) {
	tests := []struct {
		host    Host
		url     string
		changed bool
	}{
		{Host{URL: "ssh://root:secret@example.org:2222"}, "ssh://root@example.org:2222", true},
		{Host{URL: "ssh://root:@example.org"}, "ssh://root@example.org", true},
		{Host{URL: "ssh://root:p%40ss@example.org"}, "ssh://root@example.org", true},
		{Host{URL: "ssh://root@example.org", Password: "secret"}, "ssh://root@example.org", true},
		{Host{URL: "ssh://root@example.org"}, "ssh://root@example.org", false},
		{Host{URL: "ssh://example.org"}, "ssh://example.org", false},
	}
	for _, tt := range tests {
		host := tt.host
		before := host.URL
		if changed := host.RemovePassword(); changed != tt.changed {
			t.Errorf("%q: changed = %v", before, changed)
		}
		if host.URL != tt.url || host.Password != "" {
			t.Errorf("%q: url %q, password %q", before, host.URL, host.Password)
		}
	}
}

func TestHostClientConfigWithoutKey(t *testing.T) {
	host := Host{Name: "h", URL: "ssh://root@example.org", Password: "legacy"}
	if _, err := host.ClientConfig(nil); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Errorf("ClientConfig without key: %v", err)
	}
}
