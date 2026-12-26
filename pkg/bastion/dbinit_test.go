package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"os"
	"sort"
	"testing"

	"github.com/alterway/sshportal/pkg/dbmodels"
)

func TestCloseNodeActiveSessions(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	active, closed := string(dbmodels.SessionStatusActive), string(dbmodels.SessionStatusClosed)
	sessions := []dbmodels.Session{
		{Comment: "close: active on this node", Status: active, Node: "node1"},
		{Comment: "close: active without node", Status: active},
		{Comment: "keep: active on another node", Status: active, Node: "node2"},
		{Comment: "keep: closed on this node", Status: closed, Node: "node1"},
	}
	for i := range sessions {
		if err := db.Create(&sessions[i]).Error; err != nil {
			t.Fatalf("create session: %v", err)
		}
	}

	if err := closeNodeActiveSessions(db, "node1"); err != nil {
		t.Fatalf("%v", err)
	}

	var stillActive []string
	if err := db.Model(&dbmodels.Session{}).Where("status = ?", active).Pluck("comment", &stillActive).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if len(stillActive) != 1 || stillActive[0] != "keep: active on another node" {
		t.Errorf("active sessions after closing: %v", stillActive)
	}
	var withError []string
	if err := db.Model(&dbmodels.Session{}).Where("err_msg <> ''").Pluck("comment", &withError).Error; err != nil {
		t.Fatalf("%v", err)
	}
	sort.Strings(withError)
	if len(withError) != 2 || withError[0] != "close: active on this node" || withError[1] != "close: active without node" {
		t.Errorf("sessions closed by the startup: %v", withError)
	}
}

// Migration 35 adds the node columns to a database created without them.
func TestMigrationSessionNode(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	migrator := db.Migrator()
	for _, column := range dbmodels.SessionNewColumns {
		if err := migrator.DropColumn(&dbmodels.Session{}, column); err != nil {
			t.Fatalf("drop column %s: %v", column, err)
		}
	}
	if err := db.Exec("DELETE FROM migrations WHERE id = ?", "35").Error; err != nil {
		t.Fatalf("%v", err)
	}

	if err := DBInit(db, "", "test", false); err != nil {
		t.Fatalf("%v", err)
	}
	for _, column := range dbmodels.SessionNewColumns {
		if !migrator.HasColumn(&dbmodels.Session{}, column) {
			t.Errorf("column %s not added by migration 35", column)
		}
	}
	// and a second run leaves them as they are
	if err := addMissingColumns(db, &dbmodels.Session{}, dbmodels.SessionNewColumns); err != nil {
		t.Errorf("%v", err)
	}
}

// The default objects are created in a new database only; the host key is
// created again when missing (sshportal can't start without it).
func TestDefaultObjectsOnlyInNewDatabase(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	count := func(model interface{}, where string, args ...interface{}) int64 {
		t.Helper()
		var n int64
		if err := db.Model(model).Where(where, args...).Count(&n).Error; err != nil {
			t.Fatalf("%v", err)
		}
		return n
	}
	// created by SetupBase on a new database
	if count(&dbmodels.SSHKey{}, "name IN ?", []string{"default", "host"}) != 2 ||
		count(&dbmodels.HostGroup{}, "name = ?", "default") != 1 ||
		count(&dbmodels.UserGroup{}, "name = ?", "default") != 1 ||
		count(&dbmodels.ACL{}, "1 = 1") != 1 ||
		count(&dbmodels.User{}, "1 = 1") != 1 {
		t.Fatalf("default objects missing in a new database")
	}

	for _, model := range []interface{}{&dbmodels.SSHKey{}, &dbmodels.HostGroup{}, &dbmodels.UserGroup{}, &dbmodels.ACL{}} {
		if err := db.Unscoped().Where("1 = 1").Delete(model).Error; err != nil {
			t.Fatalf("%v", err)
		}
	}
	if err := DBInit(db, "", "test", false); err != nil {
		t.Fatalf("%v", err)
	}

	if n := count(&dbmodels.HostGroup{}, "1 = 1") + count(&dbmodels.UserGroup{}, "1 = 1") + count(&dbmodels.ACL{}, "1 = 1"); n != 0 {
		t.Errorf("%d default groups or ACLs created again in an existing database", n)
	}
	if count(&dbmodels.SSHKey{}, "name = ?", "default") != 0 {
		t.Errorf("default key created again in an existing database")
	}
	if count(&dbmodels.SSHKey{}, "name = ?", "host") != 1 {
		t.Errorf("host key not created again")
	}
}

// Migration 37 deletes the passwords of the hosts, removed hosts included.
func TestMigrationRemoveHostPasswords(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	hosts := []dbmodels.Host{
		{Name: "url", URL: "ssh://root:secret@example.org:2222"},
		{Name: "column", URL: "ssh://root@example.org", Password: "secret"},
		{Name: "legacy", Addr: "example.org:22", User: "root", Password: "secret"},
		{Name: "removed", URL: "ssh://root:secret@example.org"},
		{Name: "key", URL: "ssh://root@example.org"},
	}
	for i := range hosts {
		if err := db.Create(&hosts[i]).Error; err != nil {
			t.Fatalf("create host: %v", err)
		}
	}
	if err := db.Delete(&hosts[3]).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := db.Exec("DELETE FROM migrations WHERE id = ?", "37").Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := DBInit(db, "", "test", false); err != nil {
		t.Fatalf("%v", err)
	}

	var after []dbmodels.Host
	if err := db.Unscoped().Order("id").Find(&after).Error; err != nil {
		t.Fatalf("%v", err)
	}
	want := map[string]string{
		"url":     "ssh://root@example.org:2222",
		"column":  "ssh://root@example.org",
		"legacy":  "",
		"removed": "ssh://root@example.org",
		"key":     "ssh://root@example.org",
	}
	for _, host := range after {
		if host.Password != "" || host.URL != want[host.Name] {
			t.Errorf("host %q: url %q, password %q", host.Name, host.URL, host.Password)
		}
	}
}
