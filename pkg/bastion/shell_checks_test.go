package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/alterway/sshportal/pkg/dbmodels"
)

func TestCheckNameAvailable(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	// created by DBInit
	if err := checkNameAvailable(db, &dbmodels.HostGroup{}, "host group", "default"); err == nil || !strings.Contains(err.Error(), `a host group named "default" already exists`) {
		t.Errorf("existing name: %v", err)
	}
	if err := checkNameAvailable(db, &dbmodels.SSHKey{}, "key", "default"); err == nil {
		t.Errorf("existing key name: no error")
	}
	if err := checkNameAvailable(db, &dbmodels.HostGroup{}, "host group", "unused"); err != nil {
		t.Errorf("free name: %v", err)
	}
}

func TestCheckAdminsLeft(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	var admin dbmodels.User
	if err := db.First(&admin).Error; err != nil {
		t.Fatalf("%v", err)
	}
	other := dbmodels.User{Name: "other", Email: "other@example.com"}
	if err := db.Create(&other).Error; err != nil {
		t.Fatalf("%v", err)
	}

	if err := checkAdminsLeft(db, []uint{admin.ID}); err == nil {
		t.Errorf("removing the only admin: no error")
	}
	if err := checkAdminsLeft(db, []uint{other.ID}); err != nil {
		t.Errorf("removing a user who isn't admin: %v", err)
	}

	var adminRole dbmodels.UserRole
	if err := db.Where("name = ?", UserAdminName).First(&adminRole).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := db.Model(&other).Association("Roles").Append(&adminRole); err != nil {
		t.Fatalf("%v", err)
	}
	if err := checkAdminsLeft(db, []uint{admin.ID}); err != nil {
		t.Errorf("removing an admin when another one is left: %v", err)
	}
	if err := checkAdminsLeft(db, []uint{admin.ID, other.ID}); err == nil {
		t.Errorf("removing all the admins: no error")
	}
}

func TestWarnACLHostPatterns(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	warnACLHostPatterns(db)
	if buf.Len() != 0 {
		t.Errorf("warning without host pattern: %q", buf.String())
	}

	acl := dbmodels.ACL{Action: string(dbmodels.ACLActionAllow), HostPattern: "web-*"}
	if err := db.Create(&acl).Error; err != nil {
		t.Fatalf("%v", err)
	}
	warnACLHostPatterns(db)
	if !strings.Contains(buf.String(), "host patterns are not implemented yet") {
		t.Errorf("no warning for an ACL with a host pattern: %q", buf.String())
	}
}

func TestParseInputURL(t *testing.T) {
	valid := map[string]string{
		"root@example.org":            "ssh://root@example.org",
		"ssh://root@example.org:2222": "ssh://root@example.org:2222",
		"example.org":                 "ssh://example.org",
	}
	for input, want := range valid {
		u, err := parseInputURL(input)
		if err != nil || u.String() != want {
			t.Errorf("%q: %v, %v", input, u, err)
		}
	}
	for _, input := range []string{
		"telnet://root@example.org",
		"http://example.org",
		"root:secret@example.org",
		"ssh://root:@example.org",
	} {
		if _, err := parseInputURL(input); err == nil {
			t.Errorf("%q accepted", input)
		}
	}
}
