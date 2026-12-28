package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"os"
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
