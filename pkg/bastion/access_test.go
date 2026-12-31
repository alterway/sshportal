package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
)

func TestLoadConnUser(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	user, key, _ := createTestUser(t, db, "alice")
	var admin dbmodels.UserRole
	if err := db.Where("name = ?", "admin").First(&admin).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := db.Model(&user).Association("Roles").Append(&admin); err != nil {
		t.Fatalf("%v", err)
	}

	got, err := loadConnUser(db, user.ID, key.ID)
	if err != nil || !got.HasRole("admin") {
		t.Fatalf("loadConnUser() = %v, %v, want the admin role", got.Roles, err)
	}

	// a role removed applies at the next load
	if err := db.Model(&user).Association("Roles").Delete(&admin); err != nil {
		t.Fatalf("%v", err)
	}
	if got, err = loadConnUser(db, user.ID, key.ID); err != nil || got.HasRole("admin") {
		t.Errorf("role removed: loadConnUser() = %v, %v, want no admin role", got.Roles, err)
	}

	// key removed
	if err := db.Delete(&key).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := loadConnUser(db, user.ID, key.ID); !errors.Is(err, errAccessRevoked) {
		t.Errorf("key removed: loadConnUser() error = %v, want errAccessRevoked", err)
	}

	// user removed (hard delete, like `user rm`)
	bob, bobKey, _ := createTestUser(t, db, "bob")
	if err := db.Unscoped().Delete(&bob).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if _, err := loadConnUser(db, bob.ID, bobKey.ID); !errors.Is(err, errAccessRevoked) {
		t.Errorf("user removed: loadConnUser() error = %v, want errAccessRevoked", err)
	}
}

func TestCheckAccess(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	user, key, _ := createTestUser(t, db, "alice")
	host := createTestHost(t, db, "web")
	hop := createTestHost(t, db, "hop")
	hostIDs := []uint{host.ID, hop.ID}

	if err := checkAccess(db, "", user.ID, key.ID, hostIDs); err != nil {
		t.Fatalf("allowed by the default ACL: %v", err)
	}

	// a deny ACL on the hop only (its own group), of smaller weight
	denied := dbmodels.HostGroup{Name: "denied"}
	if err := db.Create(&denied).Error; err != nil {
		t.Fatalf("%v", err)
	}
	var userGroup dbmodels.UserGroup
	if err := db.Where("name = ?", "default").First(&userGroup).Error; err != nil {
		t.Fatalf("%v", err)
	}
	acl := dbmodels.ACL{Action: string(dbmodels.ACLActionDeny), Weight: 0, UserGroups: []*dbmodels.UserGroup{&userGroup}, HostGroups: []*dbmodels.HostGroup{&denied}}
	if err := db.Create(&acl).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := db.Model(&hop).Association("Groups").Append(&denied); err != nil {
		t.Fatalf("%v", err)
	}
	if err := checkAccess(db, "", user.ID, key.ID, hostIDs); !errors.Is(err, errAccessRevoked) {
		t.Errorf("hop denied: checkAccess() error = %v, want errAccessRevoked", err)
	}
	if err := checkAccess(db, "", user.ID, key.ID, []uint{host.ID}); err != nil {
		t.Errorf("host still allowed: %v", err)
	}

	// host removed
	if err := db.Delete(&host).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := checkAccess(db, "", user.ID, key.ID, []uint{host.ID}); !errors.Is(err, errAccessRevoked) {
		t.Errorf("host removed: checkAccess() error = %v, want errAccessRevoked", err)
	}
}

func TestWatchAccess(t *testing.T) {
	// a database error keeps the connection, a revocation closes it once
	results := make(chan error, 3)
	results <- errors.New("database unavailable")
	results <- nil
	results <- errAccessRevoked
	revoked := make(chan error, 2)
	done := make(chan struct{})
	go func() {
		watchAccess(time.Millisecond, make(chan struct{}), func() error { return <-results }, func(err error) { revoked <- err })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watchAccess didn't return after the revocation")
	}
	if len(revoked) != 1 || !errors.Is(<-revoked, errAccessRevoked) {
		t.Errorf("revoke not called once with errAccessRevoked")
	}

	// stopped (the session ended): no more checks
	stop := make(chan struct{})
	close(stop)
	watchAccess(time.Hour, stop, func() error { t.Error("check after stop"); return nil }, func(error) {})
}
