package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alterway/sshportal/pkg/dbmodels"

	"golang.org/x/crypto/ssh"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// testAuthorizedKey returns a new public key in the authorized_keys format.
func testAuthorizedKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment
}

// emptyDB opens a new database, not initialized.
func emptyDB(t *testing.T) *gorm.DB {
	t.Helper()
	tmpDir := t.TempDir()
	db, err := gorm.Open(sqlite.Open(filepath.Join(tmpDir, "sshportal.db?_foreign_keys=on")), &gorm.Config{})
	if err != nil {
		t.Fatalf("%v", err)
	}
	return db
}

func TestNewUserKey(t *testing.T) {
	line := testAuthorizedKey(t, "bob@laptop")
	key, err := newUserKey("  " + line + "\n")
	if err != nil {
		t.Fatalf("%v", err)
	}
	if key.Comment != "bob@laptop" || !strings.HasPrefix(key.AuthorizedKey, "ssh-ed25519 ") || len(key.Key) == 0 {
		t.Errorf("unexpected key: %+v", key)
	}
	if _, err := newUserKey("ssh-ed25519 notbase64"); err == nil {
		t.Errorf("invalid key accepted")
	}
}

func TestCheckUserKeyUnused(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	key, err := newUserKey(testAuthorizedKey(t, "used"))
	if err != nil {
		t.Fatalf("%v", err)
	}
	if err := checkUserKeyUnused(db, key); err != nil {
		t.Errorf("new key refused: %v", err)
	}
	user := dbmodels.User{Name: "bob", Email: "bob@example.org", Keys: []*dbmodels.UserKey{&key}}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := checkUserKeyUnused(db, key); err == nil {
		t.Errorf("key already used accepted")
	}
}

// With SSHPORTAL_DEFAULT_ADMIN_KEY, the first admin gets this key and no
// invitation.
func TestFirstAdminWithKey(t *testing.T) {
	line := testAuthorizedKey(t, "admin")
	t.Setenv("SSHPORTAL_DEFAULT_ADMIN_KEY", line)
	db := emptyDB(t)
	if err := DBInit(db, "", "test", true); err != nil {
		t.Fatalf("%v", err)
	}
	var admin dbmodels.User
	if err := db.Preload("Keys").Preload("Roles").First(&admin).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if admin.InviteToken != "" {
		t.Errorf("admin with an invite token: %q", admin.InviteToken)
	}
	if len(admin.Keys) != 1 || !strings.HasPrefix(line, strings.TrimSpace(admin.Keys[0].AuthorizedKey)) {
		t.Errorf("admin keys: %+v", admin.Keys)
	}
	if len(admin.Roles) != 1 || admin.Roles[0].Name != UserAdmin {
		t.Errorf("admin roles: %+v", admin.Roles)
	}
}

// Without SSHPORTAL_DEFAULT_ADMIN_KEY, the first admin can't be created when
// the invitations are disabled; an invalid key is refused.
func TestFirstAdminInviteDisabled(t *testing.T) {
	t.Setenv("SSHPORTAL_DEFAULT_ADMIN_KEY", "")
	if err := DBInit(emptyDB(t), "", "test", true); err == nil || !strings.Contains(err.Error(), "SSHPORTAL_DEFAULT_ADMIN_KEY") {
		t.Errorf("first start without admin key: %v", err)
	}
	t.Setenv("SSHPORTAL_DEFAULT_ADMIN_KEY", "not a key")
	if err := DBInit(emptyDB(t), "", "test", false); err == nil {
		t.Errorf("invalid admin key accepted")
	}
}
