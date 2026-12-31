package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"net"
	"testing"
	"time"
)

func TestAuthLimiter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := NewAuthLimiter(3, 10*time.Minute)
	l.now = func() time.Time { return now }

	l.Failure("1.2.3.4")
	l.Failure("1.2.3.4")
	if l.Banned("1.2.3.4") {
		t.Fatalf("banned before the limit")
	}
	// a successful login resets the count (keys of an agent tried first)
	l.Success("1.2.3.4")
	l.Failure("1.2.3.4")
	l.Failure("1.2.3.4")
	if l.Banned("1.2.3.4") {
		t.Fatalf("count not reset by a success")
	}
	l.Failure("1.2.3.4")
	if !l.Banned("1.2.3.4") {
		t.Fatalf("not banned at the limit")
	}
	if l.Banned("5.6.7.8") {
		t.Errorf("another address banned")
	}
	// a success doesn't lift a ban
	l.Success("1.2.3.4")
	if !l.Banned("1.2.3.4") {
		t.Errorf("ban lifted by a success")
	}
	now = now.Add(11 * time.Minute)
	if l.Banned("1.2.3.4") {
		t.Errorf("still banned after the duration")
	}
	// failures older than the period are forgotten
	l.Failure("1.2.3.4")
	l.Failure("1.2.3.4")
	now = now.Add(11 * time.Minute)
	l.Failure("1.2.3.4")
	if l.Banned("1.2.3.4") {
		t.Errorf("banned for failures spread over more than the period")
	}
}

func TestAuthLimiterDisabled(t *testing.T) {
	var l *AuthLimiter = NewAuthLimiter(0, time.Minute)
	if l != nil {
		t.Fatalf("limiter with 0 failures")
	}
	for i := 0; i < 100; i++ {
		l.Failure("1.2.3.4")
	}
	if l.Banned("1.2.3.4") {
		t.Errorf("nil limiter bans")
	}
}

func TestRemoteIP(t *testing.T) {
	for addr, want := range map[net.Addr]string{
		&net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 2222}: "10.0.0.1",
		&net.TCPAddr{IP: net.ParseIP("::1"), Port: 2222}:      "::1",
	} {
		if got := remoteIP(addr); got != want {
			t.Errorf("remoteIP(%v) = %q", addr, got)
		}
	}
	if remoteIP(nil) != "" {
		t.Errorf("remoteIP(nil)")
	}
}
