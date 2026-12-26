package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"log"
	"net"
	"sync"
	"time"
)

// AuthLimiter bans the addresses with too many authentication failures (unknown
// keys, invalid invitations, passwords): after maxFailures failures within
// banDuration, the address is refused for banDuration. A successful
// authentication resets its count, so that the keys of an SSH agent tried
// before the right one don't ban their user. It is kept in memory, per
// instance. A nil AuthLimiter allows everything.
type AuthLimiter struct {
	mu          sync.Mutex
	maxFailures int
	banDuration time.Duration
	entries     map[string]*authFailures
	lastPrune   time.Time
	now         func() time.Time
}

type authFailures struct {
	count       int
	first       time.Time
	bannedUntil time.Time
}

// NewAuthLimiter returns a limiter, or nil (no limit) when maxFailures or
// banDuration is not positive.
func NewAuthLimiter(maxFailures int, banDuration time.Duration) *AuthLimiter {
	if maxFailures <= 0 || banDuration <= 0 {
		return nil
	}
	return &AuthLimiter{
		maxFailures: maxFailures,
		banDuration: banDuration,
		entries:     map[string]*authFailures{},
		now:         time.Now,
	}
}

// Banned tells whether the address is currently banned.
func (l *AuthLimiter) Banned(ip string) bool {
	if l == nil || ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[ip]
	return entry != nil && l.now().Before(entry.bannedUntil)
}

// Failure records an authentication failure of the address, and bans it when
// it reaches the limit.
func (l *AuthLimiter) Failure(ip string) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.prune(now)
	entry := l.entries[ip]
	if entry == nil || now.Sub(entry.first) > l.banDuration {
		entry = &authFailures{first: now}
		l.entries[ip] = entry
	}
	if now.Before(entry.bannedUntil) {
		return
	}
	entry.count++
	if entry.count >= l.maxFailures {
		entry.bannedUntil = now.Add(l.banDuration)
		log.Printf("Auth ban: remote=%q failures=%d duration=%s", ip, entry.count, l.banDuration)
	}
}

// Success forgets the failures of the address.
func (l *AuthLimiter) Success(ip string) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.entries[ip]
	if entry != nil && !l.now().Before(entry.bannedUntil) {
		delete(l.entries, ip)
	}
}

// prune removes the expired entries, at most once a minute.
func (l *AuthLimiter) prune(now time.Time) {
	if now.Sub(l.lastPrune) < time.Minute {
		return
	}
	l.lastPrune = now
	for ip, entry := range l.entries {
		if now.Sub(entry.first) > l.banDuration && !now.Before(entry.bannedUntil) {
			delete(l.entries, ip)
		}
	}
}

// remoteIP returns the IP of a remote address, without its port.
func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
