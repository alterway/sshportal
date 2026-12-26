package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"errors"
	"fmt"
	"strings"

	"github.com/alterway/sshportal/pkg/dbmodels"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

// errInviteDisabled is returned by the features relying on the invitations
// when they are disabled on this instance.
var errInviteDisabled = errors.New("invitations are disabled on this instance (--disable-invite): create the user with 'user create --key'")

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
