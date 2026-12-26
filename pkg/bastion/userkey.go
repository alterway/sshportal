package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/alterway/sshportal/pkg/dbmodels"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

// errInviteDisabled is returned by the features relying on the invitations
// when they are disabled on this instance.
var errInviteDisabled = errors.New("invitations are disabled on this instance (--disable-invite): create the user with 'user create --key'")

// inviteTokenHashPrefix marks the invitation tokens stored hashed (since
// migration 38): the token itself is only shown when it is created.
const inviteTokenHashPrefix = "sha256:"

// hashInviteToken returns the form stored in the database of an invitation
// token given by a user: always hashed, so that a stored hash (read from the
// database, a backup or a log) is not itself a valid token.
func hashInviteToken(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return inviteTokenHashPrefix + hex.EncodeToString(sum[:])
}

// storedInviteToken hashes a stored token that is still in clear (database
// before migration 38, older backup), and leaves a hashed one unchanged. Only
// for stored values, never for a token given by a user (see hashInviteToken).
func storedInviteToken(value string) string {
	if strings.HasPrefix(value, inviteTokenHashPrefix) {
		return value
	}
	return hashInviteToken(value)
}

// newInviteToken returns a new invitation token, and its hashed form to store.
func newInviteToken() (token, hashed string, err error) {
	if token, err = randStringBytes(16); err != nil {
		return "", "", err
	}
	return token, hashInviteToken(token), nil
}

// invitedLabel is shown by 'user ls' for a pending invitation (the token itself
// is stored hashed).
func invitedLabel(inviteToken string) string {
	if inviteToken == "" {
		return ""
	}
	return "yes"
}

// hashInviteTokens hashes the invitation tokens stored in clear (before
// migration 38, or restored from an older backup), removed users included.
func hashInviteTokens(tx *gorm.DB) error {
	var users []dbmodels.User
	if err := tx.Unscoped().Select("id", "invite_token").
		Where("invite_token <> '' AND invite_token NOT LIKE ?", inviteTokenHashPrefix+"%").
		Find(&users).Error; err != nil {
		return err
	}
	for _, user := range users {
		if err := tx.Unscoped().Model(&dbmodels.User{}).Where("id = ?", user.ID).
			Update("invite_token", storedInviteToken(user.InviteToken)).Error; err != nil {
			return fmt.Errorf("failed to hash the invitation of user %d: %v", user.ID, err)
		}
	}
	return nil
}

// newUserKey parses a public key in the authorized_keys format ("ssh-ed25519
// AAAA... comment") into a user key, not saved.
func newUserKey(line string) (dbmodels.UserKey, error) {
	key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil {
		return dbmodels.UserKey{}, fmt.Errorf("invalid public key %q: %v", line, err)
	}
	return dbmodels.UserKey{
		Key:           key.Marshal(),
		Comment:       comment,
		AuthorizedKey: string(ssh.MarshalAuthorizedKey(key)),
	}, nil
}

// checkUserKeyUnused refuses a key already associated with a user: the users
// are identified by their key at login.
func checkUserKeyUnused(db *gorm.DB, key dbmodels.UserKey) error {
	var count int64
	if err := db.Model(&dbmodels.UserKey{}).Where("authorized_key = ?", key.AuthorizedKey).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("the key %q is already associated with a user", strings.TrimSpace(key.AuthorizedKey))
	}
	return nil
}

// checkUserGroupsFound reports the user groups asked by name or ID that don't
// exist: without it, a typo creates the user without this group.
func checkUserGroupsFound(identifiers []string, groups []*dbmodels.UserGroup) error {
	found := map[string]bool{}
	for _, group := range groups {
		found[group.Name] = true
		found[strconv.FormatUint(uint64(group.ID), 10)] = true
	}
	var missing []string
	for _, identifier := range identifiers {
		if !found[identifier] {
			missing = append(missing, identifier)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("user group(s) not found: %s", strings.Join(missing, ", "))
	}
	return nil
}
