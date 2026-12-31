package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/alterway/sshportal/pkg/dbmodels"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func SetupBase(aesKey string) (*gorm.DB, string, error) {
	tmpDir, err := os.MkdirTemp("", "sshportal")

	if err != nil {
		return nil, "", fmt.Errorf("Can't setup test: %v", err)
	}
	//

	db, err := gorm.Open(sqlite.Open(filepath.Join(tmpDir, "sshportal.db?_foreign_keys=on")), &gorm.Config{})
	if err != nil {
		return nil, "", fmt.Errorf("Can't setup test DB: %v", err)
	}

	DBInit(db, aesKey, "test", false)

	return db, tmpDir, nil
}

func TestCheckACLs(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	defer os.RemoveAll(tmpDir)

	if err != nil {
		t.Errorf("%v", err)
	}
	// create dummy objects
	var hostGroup dbmodels.HostGroup
	if err := dbmodels.HostGroupsByIdentifiers(db, []string{"default"}).First(&hostGroup).Error; err != nil {
		t.Errorf("Can't create host")
	}

	if err := db.Create(&dbmodels.Host{Groups: []*dbmodels.HostGroup{&hostGroup}}).Error; err != nil {
		t.Errorf("%v", err)
	}

	var (
		hosts []dbmodels.Host
		users []dbmodels.User
	)
	db.Preload("Groups").Preload("Groups.ACLs").Find(&hosts)
	db.Preload("Groups").Preload("Groups.ACLs").Find(&users)

	// test
	action := checkACLs(users[0], hosts[0], "")
	if action != string(dbmodels.ACLActionAllow) {
		t.Errorf("ACL test fail")
	}
}

func TestCheckACLsEqualWeightDenyWins(t *testing.T) {
	deny, allow := string(dbmodels.ACLActionDeny), string(dbmodels.ACLActionAllow)
	for _, tc := range []struct {
		name string
		acls []*dbmodels.ACL
		want string
	}{
		{"deny then allow", []*dbmodels.ACL{{Model: gorm.Model{ID: 1}, Action: deny, Weight: 5}, {Model: gorm.Model{ID: 2}, Action: allow, Weight: 5}}, deny},
		{"allow then deny", []*dbmodels.ACL{{Model: gorm.Model{ID: 1}, Action: allow, Weight: 5}, {Model: gorm.Model{ID: 2}, Action: deny, Weight: 5}}, deny},
		{"smaller weight allow", []*dbmodels.ACL{{Model: gorm.Model{ID: 1}, Action: deny, Weight: 5}, {Model: gorm.Model{ID: 2}, Action: allow, Weight: 1}}, allow},
		{"smaller weight deny", []*dbmodels.ACL{{Model: gorm.Model{ID: 1}, Action: allow, Weight: 0}, {Model: gorm.Model{ID: 2}, Action: deny, Weight: 3}}, allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userGroup := &dbmodels.UserGroup{ACLs: tc.acls}
			hostGroup := &dbmodels.HostGroup{ACLs: tc.acls}
			user := dbmodels.User{Groups: []*dbmodels.UserGroup{userGroup}}
			host := dbmodels.Host{Groups: []*dbmodels.HostGroup{hostGroup}}
			// the ACLs come from a map: the result must not depend on its order
			for range 50 {
				if got := checkACLs(user, host, ""); got != tc.want {
					t.Fatalf("checkACLs() = %q, want %q", got, tc.want)
				}
			}
		})
	}
}
