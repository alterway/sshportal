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

func TestHashInviteToken(t *testing.T) {
	hashed := hashInviteToken("abcdefghij")
	if !strings.HasPrefix(hashed, inviteTokenHashPrefix) || len(hashed) != len(inviteTokenHashPrefix)+64 {
		t.Errorf("hashed token %q", hashed)
	}
	// a stored hash given as a token must not match itself
	if hashInviteToken(hashed) == hashed || hashInviteToken("") != "" {
		t.Errorf("hashed token passed through, or empty token changed")
	}
	if storedInviteToken(hashed) != hashed || storedInviteToken("abcdefghij") != hashed || storedInviteToken("") != "" {
		t.Errorf("storedInviteToken")
	}
	token, stored, err := newInviteToken()
	if err != nil || len(token) != 16 || stored != hashInviteToken(token) {
		t.Errorf("newInviteToken: %q %q %v", token, stored, err)
	}
}

// Migration 38 hashes the invitation tokens stored in clear, removed users
// included.
func TestMigrationHashInviteTokens(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	already := hashInviteToken("alreadyhashed")
	users := []dbmodels.User{
		{Name: "clear", Email: "clear@example.org", InviteToken: "cleartoken1"},
		{Name: "removed", Email: "removed@example.org", InviteToken: "cleartoken2"},
		{Name: "hashed", Email: "hashed@example.org", InviteToken: already},
		{Name: "none", Email: "none@example.org"},
	}
	for i := range users {
		if err := db.Create(&users[i]).Error; err != nil {
			t.Fatalf("%v", err)
		}
	}
	if err := db.Delete(&users[1]).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := db.Exec("DELETE FROM migrations WHERE id = ?", "38").Error; err != nil {
		t.Fatalf("%v", err)
	}
	if err := DBInit(db, "", "test", false); err != nil {
		t.Fatalf("%v", err)
	}
	want := map[string]string{
		"clear":   hashInviteToken("cleartoken1"),
		"removed": hashInviteToken("cleartoken2"),
		"hashed":  already,
		"none":    "",
	}
	var after []dbmodels.User
	if err := db.Unscoped().Where("name IN ?", []string{"clear", "removed", "hashed", "none"}).Find(&after).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if len(after) != 4 {
		t.Fatalf("%d users", len(after))
	}
	for _, user := range after {
		if user.InviteToken != want[user.Name] {
			t.Errorf("user %q: token %q", user.Name, user.InviteToken)
		}
	}
}

func TestCheckUserGroupsFound(t *testing.T) {
	groups := []*dbmodels.UserGroup{{Name: "devs"}}
	groups[0].ID = 7
	if err := checkUserGroupsFound([]string{"devs", "7"}, groups); err != nil {
		t.Errorf("%v", err)
	}
	if err := checkUserGroupsFound([]string{"devs", "dev"}, groups); err == nil || !strings.Contains(err.Error(), "dev") {
		t.Errorf("missing group not reported: %v", err)
	}
}

// The invitation is consumed and the key linked only once the client is
// authenticated, and only once.
func TestLinkInvite(t *testing.T) {
	db, tmpDir, err := SetupBase("")
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer os.RemoveAll(tmpDir)

	token, hashed, err := newInviteToken()
	if err != nil {
		t.Fatalf("%v", err)
	}
	user := dbmodels.User{Name: "carol", Email: "carol@example.org", InviteToken: hashed}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("%v", err)
	}
	newKey := func() ssh.PublicKey {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(testAuthorizedKey(t, "k")))
		if err != nil {
			t.Fatalf("%v", err)
		}
		return key
	}

	// the stored hash is not a valid token
	if _, err := checkInvite(&authContext{db: db, inputUsername: "invite:" + hashed}); err == nil {
		t.Errorf("stored hash accepted as a token")
	}
	invited, err := checkInvite(&authContext{db: db, inputUsername: "invite:" + token})
	if err != nil || invited.ID != user.ID {
		t.Fatalf("checkInvite: %v", err)
	}
	if _, err := checkInvite(&authContext{db: db, inputUsername: "invite:" + token, inviteDisabled: true}); err == nil {
		t.Errorf("invitation accepted while disabled")
	}

	first := &authContext{db: db, inputUsername: "invite:" + token, user: invited, inviteKey: newKey()}
	second := &authContext{db: db, inputUsername: "invite:" + token, user: invited, inviteKey: newKey()}
	if err := linkInvite(first); err != nil {
		t.Fatalf("linkInvite: %v", err)
	}
	if err := linkInvite(first); err != nil {
		t.Errorf("second session of the same connection: %v", err)
	}
	if err := linkInvite(second); err == nil {
		t.Errorf("invitation used twice")
	}
	var after dbmodels.User
	if err := db.Preload("Keys").First(&after, user.ID).Error; err != nil {
		t.Fatalf("%v", err)
	}
	if after.InviteToken != "" || len(after.Keys) != 1 {
		t.Errorf("after the invitation: token %q, %d keys", after.InviteToken, len(after.Keys))
	}
}
