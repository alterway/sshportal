package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alterway/sshportal/pkg/dbmodels"
)

// A hop not found or a loop of hops is an error (the connection is refused),
// instead of a connection going on directly to the host.
func TestHopOf(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	hop := dbmodels.Host{Name: "hop", URL: "ssh://root@hop.example.org"}
	if err := db.Create(&hop).Error; err != nil {
		t.Fatalf("create host: %v", err)
	}
	host := dbmodels.Host{Name: "host", URL: "ssh://root@example.org", HopID: hop.ID}
	if err := db.Create(&host).Error; err != nil {
		t.Fatalf("create host: %v", err)
	}

	got, err := hopOf(db, &host, map[uint]bool{host.ID: true})
	if err != nil || got.Name != "hop" {
		t.Errorf("hop of host: %v, %v", got, err)
	}

	if _, err := hopOf(db, &host, map[uint]bool{host.ID: true, hop.ID: true}); err == nil || !strings.Contains(err.Error(), "loop") {
		t.Errorf("loop of hops: %v", err)
	}

	// a hop_id that designates no host (database without the foreign key)
	notFound := dbmodels.Host{Name: "not-found", HopID: hop.ID + 1000}
	if _, err := hopOf(db, &notFound, map[uint]bool{}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("hop not found: %v", err)
	}

	// a removed (soft deleted) hop isn't used either
	if err := db.Delete(&hop).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := hopOf(db, &host, map[uint]bool{host.ID: true}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("removed hop: %v", err)
	}
}

// The SSH library calls the public key callback for the keys a client only
// offers, before any signature: it must not run the ACL checks, nor
// --acl-check-cmd, for a client that may not own the key.
func TestPublicKeyAuthNoACLCheck(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	_, _, pub := createTestUser(t, db, "alice")
	createTestHost(t, db, "web")

	marker := filepath.Join(tmpDir, "acl-check-cmd-ran")
	cmd := filepath.Join(tmpDir, "acl-check-cmd")
	if err := os.WriteFile(cmd, []byte("#!/bin/sh\ntouch "+marker+"\necho allow\n"), 0o700); err != nil {
		t.Fatalf("%v", err)
	}

	handler := PublicKeyAuthHandler(db, AuthConfig{ACLCheckCmd: cmd})
	if err := handler(newTestContext("web"), pub); err != nil {
		t.Fatalf("known key rejected: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Errorf("--acl-check-cmd ran during the public key authentication")
	}
}
