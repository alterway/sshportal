package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
	"github.com/alterway/sshportal/pkg/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// NodeHeartbeatInterval is the interval between two updates of the
// LastSeenAt of the node; a node not seen for nodeAliveIntervals of them is
// considered stopped.
const (
	NodeHeartbeatInterval = time.Minute
	nodeAliveIntervals    = 3
)

// NodeInfo describes this instance, recorded in the nodes table.
type NodeInfo struct {
	Name, Version, GitSha, BindAddr string
}

// StartNode registers this instance in the nodes table, logs its startup as
// an event, warns if the running nodes don't all have the same version, then
// starts the heartbeat (which warns too when the running versions change).
func StartNode(db *gorm.DB, info NodeInfo) error {
	if err := registerNode(db, info, time.Now()); err != nil {
		return err
	}
	dbmodels.NewEvent("system", "started").
		SetArg("node", info.Name).
		SetArg("version", info.Version).
		SetArg("git_sha", info.GitSha).
		SetArg("migration", LastMigrationID).
		Log(db)

	lastWarning := warnNodeVersions(db, time.Now(), "")
	go func() {
		ticker := time.NewTicker(NodeHeartbeatInterval)
		defer ticker.Stop()
		for range ticker.C {
			if err := nodeHeartbeat(db, info, time.Now()); err != nil {
				log.Printf("warning: node heartbeat: %v", err)
				continue
			}
			lastWarning = warnNodeVersions(db, time.Now(), lastWarning)
		}
	}()
	return nil
}

// registerNode creates or updates the row of this instance.
func registerNode(db *gorm.DB, info NodeInfo, now time.Time) error {
	node := dbmodels.Node{
		Name:       info.Name,
		Version:    info.Version,
		GitSha:     info.GitSha,
		Migration:  LastMigrationID,
		BindAddr:   info.BindAddr,
		StartedAt:  now,
		LastSeenAt: now,
	}
	return db.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "name"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"updated_at", "version", "git_sha", "migration", "bind_addr", "started_at", "last_seen_at",
		}),
	}).Create(&node).Error
}

// nodeHeartbeat updates the LastSeenAt of this instance (registering it again
// if its row has been deleted).
func nodeHeartbeat(db *gorm.DB, info NodeInfo, now time.Time) error {
	result := db.Model(&dbmodels.Node{}).Where("name = ?", info.Name).Update("last_seen_at", now)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return registerNode(db, info, now)
	}
	return nil
}

// nodeAlive tells whether the node has been seen recently.
func nodeAlive(node dbmodels.Node, now time.Time) bool {
	return now.Sub(node.LastSeenAt) < nodeAliveIntervals*NodeHeartbeatInterval
}

// runningNodeVersions returns the versions of the running nodes, with the
// names of the nodes running each of them.
func runningNodeVersions(db *gorm.DB, now time.Time) (map[string][]string, error) {
	var nodes []dbmodels.Node
	if err := db.Order("name").Find(&nodes).Error; err != nil {
		return nil, err
	}
	versions := map[string][]string{}
	for _, node := range nodes {
		if nodeAlive(node, now) {
			versions[node.FullVersion()] = append(versions[node.FullVersion()], node.Name)
		}
	}
	return versions, nil
}

// removeNodes deletes the nodes designated by name or ID, refusing (and
// deleting none) if one of them is running: its heartbeat would register it
// again. Their sessions left active are closed (only an instance closes its
// own, at its startup, and a removed one won't start again), without stop
// date since the real end isn't known; the sessions keep the name of their
// node.
func removeNodes(db *gorm.DB, identifiers []string, now time.Time) error {
	var nodes []dbmodels.Node
	if err := dbmodels.GenericNameOrID(db, identifiers).Find(&nodes).Error; err != nil {
		return err
	}
	if len(nodes) == 0 {
		return fmt.Errorf("no such node: %s", strings.Join(identifiers, ", "))
	}
	ids := make([]uint, 0, len(nodes))
	names := make([]string, 0, len(nodes))
	for _, node := range nodes {
		if nodeAlive(node, now) {
			return fmt.Errorf("%s is running (last seen %s), stop it first",
				node.Name, utils.RelTime(node.LastSeenAt, now, "ago", ""))
		}
		ids = append(ids, node.ID)
		names = append(names, node.Name)
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&dbmodels.Session{}).
			Where("status = ? AND node IN ?", string(dbmodels.SessionStatusActive), names).
			Updates(&dbmodels.Session{
				Status: string(dbmodels.SessionStatusClosed),
				ErrMsg: "the sshportal instance of the session was removed while the session was still active",
			}).Error; err != nil {
			return err
		}
		return tx.Where("id IN ?", ids).Delete(&dbmodels.Node{}).Error
	})
}

// countNodes counts the nodes of runningNodeVersions.
func countNodes(versions map[string][]string) int {
	count := 0
	for _, names := range versions {
		count += len(names)
	}
	return count
}

// nodeVersionsWarning describes the versions of the running nodes when they
// differ ("" when they are all the same).
func nodeVersionsWarning(versions map[string][]string) string {
	if len(versions) < 2 {
		return ""
	}
	parts := make([]string, 0, len(versions))
	for version, names := range versions {
		parts = append(parts, version+": "+strings.Join(names, ", "))
	}
	sort.Strings(parts)
	return "the running nodes don't have the same version: " + strings.Join(parts, "; ")
}

// warnNodeVersions logs the version differences between the running nodes,
// when they changed since the previous warning; returns the current one.
func warnNodeVersions(db *gorm.DB, now time.Time, previous string) string {
	versions, err := runningNodeVersions(db, now)
	if err != nil {
		log.Printf("warning: can't check the versions of the nodes: %v", err)
		return previous
	}
	warning := nodeVersionsWarning(versions)
	switch {
	case warning != "" && warning != previous:
		log.Printf("warning: %s", warning)
	case warning == "" && previous != "":
		log.Printf("info: the running nodes have the same version again")
	}
	return warning
}
