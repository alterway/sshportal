package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
)

func TestNodes(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Now()
	old := now.Add(-time.Hour)
	register := func(info NodeInfo, at time.Time) {
		t.Helper()
		if err := registerNode(db, info, at); err != nil {
			t.Fatalf("register %s: %v", info.Name, err)
		}
	}
	register(NodeInfo{Name: "node1", Version: "v1", GitSha: "aaa"}, now)
	register(NodeInfo{Name: "node2", Version: "v1", GitSha: "aaa"}, now)
	// stopped long ago with another version: not compared
	register(NodeInfo{Name: "node3", Version: "v0", GitSha: "000"}, old)

	versions, err := runningNodeVersions(db, now)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if countNodes(versions) != 2 || nodeVersionsWarning(versions) != "" {
		t.Errorf("same versions: %v, warning %q", versions, nodeVersionsWarning(versions))
	}

	// node2 restarted with a new version: updated, not duplicated
	register(NodeInfo{Name: "node2", Version: "v2", GitSha: "bbb"}, now)
	var count int64
	if err := db.Model(&dbmodels.Node{}).Count(&count).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if count != 3 {
		t.Errorf("%d nodes, expected 3", count)
	}
	versions, err = runningNodeVersions(db, now)
	if err != nil {
		t.Fatalf("%v", err)
	}
	warning := nodeVersionsWarning(versions)
	if !strings.Contains(warning, "v1 (aaa): node1") || !strings.Contains(warning, "v2 (bbb): node2") || strings.Contains(warning, "node3") {
		t.Errorf("different versions: warning %q", warning)
	}
	if again := warnNodeVersions(db, now, ""); again != warning {
		t.Errorf("warnNodeVersions: %q, expected %q", again, warning)
	}

	// the heartbeat makes node3 running again, and re-registers a deleted node
	if err := nodeHeartbeat(db, NodeInfo{Name: "node3"}, now); err != nil {
		t.Fatalf("%v", err)
	}
	if err := db.Where("name = ?", "node1").Delete(&dbmodels.Node{}).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := nodeHeartbeat(db, NodeInfo{Name: "node1", Version: "v1", GitSha: "aaa"}, now); err != nil {
		t.Fatalf("%v", err)
	}
	versions, err = runningNodeVersions(db, now)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if countNodes(versions) != 3 || len(versions) != 3 {
		t.Errorf("after the heartbeats: %v", versions)
	}
	var node1 dbmodels.Node
	if err := db.Where("name = ?", "node1").First(&node1).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if node1.Migration != LastMigrationID || node1.Version != "v1" {
		t.Errorf("node1 re-registered as %+v", node1)
	}
}

func TestRemoveNodes(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Now()
	old := now.Add(-time.Hour)
	for _, node := range []struct {
		name string
		at   time.Time
	}{{"running", now}, {"stopped1", old}, {"stopped2", old}, {"stopped3", old}} {
		if err := registerNode(db, NodeInfo{Name: node.name}, node.at); err != nil {
			t.Fatalf("%v", err)
		}
	}
	names := func() []string {
		t.Helper()
		var names []string
		if err := db.Model(&dbmodels.Node{}).Order("name").Pluck("name", &names).Error; err != nil {
			t.Fatalf("%v", err)
		}
		return strings.Fields(strings.Join(names, " "))
	}

	// a running node among them: none deleted
	if err := removeNodes(db, []string{"stopped1", "running"}, now); err == nil || !strings.Contains(err.Error(), "running is running") {
		t.Errorf("removing a running node: %v", err)
	}
	if got := strings.Join(names(), " "); got != "running stopped1 stopped2 stopped3" {
		t.Errorf("nodes after the refused removal: %s", got)
	}
	if err := removeNodes(db, []string{"unknown"}, now); err == nil {
		t.Errorf("removing an unknown node: no error")
	}

	// active sessions of the removed nodes are closed, not the others
	active := string(dbmodels.SessionStatusActive)
	for _, session := range []dbmodels.Session{
		{Comment: "close", Status: active, Node: "stopped1"},
		{Comment: "keep: running node", Status: active, Node: "running"},
		{Comment: "keep: node not removed", Status: active, Node: "stopped3"},
	} {
		if err := db.Create(&session).Error; err != nil {
			t.Fatalf("%v", err)
		}
	}

	// by name and by ID
	var stopped2 dbmodels.Node
	if err := db.Where("name = ?", "stopped2").First(&stopped2).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := removeNodes(db, []string{"stopped1", fmt.Sprintf("%d", stopped2.ID)}, now); err != nil {
		t.Fatalf("%v", err)
	}
	if got := strings.Join(names(), " "); got != "running stopped3" {
		t.Errorf("nodes after the removal: %s", got)
	}
	var stillActive []string
	if err := db.Model(&dbmodels.Session{}).Where("status = ?", active).Order("comment").Pluck("comment", &stillActive).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if strings.Join(stillActive, ", ") != "keep: node not removed, keep: running node" {
		t.Errorf("active sessions after the removal: %v", stillActive)
	}
	var closed dbmodels.Session
	if err := db.Where("comment = ?", "close").First(&closed).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if closed.ErrMsg == "" || closed.StoppedAt != nil {
		t.Errorf("session closed by the removal: %+v", closed)
	}
}

func TestDatabaseMigrationID(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	if LastMigrationID != "39" {
		t.Errorf("LastMigrationID %q", LastMigrationID)
	}
	// a newer instance applied a migration unknown to this one
	if err := db.Exec("INSERT INTO migrations (id) VALUES (?)", "100").Error; err != nil {
		t.Fatalf("%v", err)
	}
	id, err := databaseMigrationID(db)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if id != "100" {
		t.Errorf("database migration %q, expected 100 (numeric order)", id)
	}
}
