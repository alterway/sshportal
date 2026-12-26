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

	if err := DBInit(db, "", "test"); err != nil {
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
