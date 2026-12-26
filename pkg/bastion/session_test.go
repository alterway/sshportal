package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
	"gorm.io/gorm"
)

// createCleanupSessions creates sessions around a 24h retention, returning
// the comments of those which must be kept by the cleanup.
func createCleanupSessions(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	now := time.Now()
	old, recent := now.Add(-48*time.Hour), now.Add(-time.Hour)
	closed, active := string(dbmodels.SessionStatusClosed), string(dbmodels.SessionStatusActive)
	sessions := []dbmodels.Session{
		{Comment: "keep: closed recently", Status: closed, StoppedAt: &recent, UpdatedAt: recent},
		{Comment: "keep: closed without stop date, updated recently", Status: closed, UpdatedAt: recent},
		{Comment: "keep: active", Status: active, UpdatedAt: old},
		{Comment: "keep: stopped recently but updated long ago", Status: closed, StoppedAt: &recent, UpdatedAt: old},
		{Comment: "delete: closed without stop date, updated long ago", Status: closed, UpdatedAt: old},
	}
	// enough expired sessions for several batches
	for range 7 {
		sessions = append(sessions, dbmodels.Session{Comment: "delete: closed long ago", Status: closed, StoppedAt: &old, UpdatedAt: old})
	}
	for i := range sessions {
		sessions[i].CreatedAt = old
		if err := db.Create(&sessions[i]).Error; err != nil {
			t.Fatalf("create session: %v", err)
		}
	}
	// a soft-deleted session is cleaned up too
	deleted := dbmodels.Session{Comment: "delete: soft-deleted", Status: closed, StoppedAt: &old, CreatedAt: old, UpdatedAt: old}
	if err := db.Create(&deleted).Error; err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := db.Delete(&deleted).Error; err != nil {
		t.Fatalf("soft-delete session: %v", err)
	}

	var kept []string
	for _, session := range sessions {
		if session.Comment[:5] == "keep:" {
			kept = append(kept, session.Comment)
		}
	}
	return kept
}

func TestCleanupOldSessions(t *testing.T) {
	for _, batchSize := range []int{0, 1, 3, 8, 1000} {
		db, tmpDir, err := SetupBase("")
		if err != nil {
			t.Fatalf("%v", err)
		}
		defer os.RemoveAll(tmpDir)
		// sessions left active by DBInit's tests aren't expected here
		if err := db.Unscoped().Where("1 = 1").Delete(&dbmodels.Session{}).Error; err != nil {
			t.Fatalf("%v", err)
		}
		expected := createCleanupSessions(t, db)

		deleted := cleanupOldSessions(db, SessionCleanupConfig{Retention: 24 * time.Hour, BatchSize: batchSize})

		if deleted != 9 {
			t.Errorf("batch size %d: %d sessions deleted, expected 9", batchSize, deleted)
		}
		var kept []string
		if err := db.Unscoped().Model(&dbmodels.Session{}).Pluck("comment", &kept).Error; err != nil {
			t.Fatalf("%v", err)
		}
		sort.Strings(kept)
		sort.Strings(expected)
		if len(kept) != len(expected) {
			t.Fatalf("batch size %d: kept %v, expected %v", batchSize, kept, expected)
		}
		for i := range kept {
			if kept[i] != expected[i] {
				t.Errorf("batch size %d: kept %v, expected %v", batchSize, kept, expected)
				break
			}
		}
	}
}

func TestCleanupOldSessionsDisabled(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)
	createCleanupSessions(t, db)

	if deleted := cleanupOldSessions(db, SessionCleanupConfig{BatchSize: 3}); deleted != 0 {
		t.Errorf("%d sessions deleted without retention, expected 0", deleted)
	}
}

func TestSessionDuration(t *testing.T) {
	now := time.Now()
	start := now.Add(-2 * time.Hour)
	stop := start.Add(10 * time.Minute)
	closed, active := string(dbmodels.SessionStatusClosed), string(dbmodels.SessionStatusActive)
	for _, tc := range []struct {
		name     string
		session  dbmodels.Session
		expected string
	}{
		{"closed with stop date", dbmodels.Session{CreatedAt: start, StoppedAt: &stop, Status: closed}, "10 minutes"},
		{"active", dbmodels.Session{CreatedAt: start, Status: active}, "2 hours"},
		{"closed without stop date", dbmodels.Session{CreatedAt: start, Status: closed}, "unknown"},
	} {
		// RelTime ends with a space (empty label)
		if got := strings.TrimSpace(sessionDuration(tc.session, now)); got != tc.expected {
			t.Errorf("%s: %q, expected %q", tc.name, got, tc.expected)
		}
	}
}
