package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
	"gorm.io/gorm"
)

// errAccessRevoked is returned when the access of an open connection was
// revoked: user or key removed, or the ACLs no longer allowing the host.
var errAccessRevoked = errors.New("access revoked")

// loadConnUser loads again, with its roles, the user of a connection
// authenticated with the key keyID. The error wraps errAccessRevoked if the
// user or the key was removed; any other error is a database error, which
// doesn't tell whether the access is still allowed.
func loadConnUser(db *gorm.DB, userID, keyID uint) (dbmodels.User, error) {
	var key dbmodels.UserKey
	if err := db.Where("id = ? AND user_id = ?", keyID, userID).First(&key).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return dbmodels.User{}, fmt.Errorf("%w: the key of the connection was removed", errAccessRevoked)
		}
		return dbmodels.User{}, err
	}
	var user dbmodels.User
	if err := db.Preload("Roles").Where("id = ?", userID).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return dbmodels.User{}, fmt.Errorf("%w: the user was removed", errAccessRevoked)
		}
		return dbmodels.User{}, err
	}
	return user, nil
}

// aclAllows tells whether the ACLs, and aclCheckCmd if set, allow the user
// to reach the host. A host not found is an error wrapping errAccessRevoked.
func aclAllows(db *gorm.DB, aclCheckCmd string, userID, hostID uint) (bool, error) {
	var user dbmodels.User
	if err := db.Preload("Groups").Preload("Groups.ACLs").Where("id = ?", userID).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, fmt.Errorf("%w: the user was removed", errAccessRevoked)
		}
		return false, err
	}
	var host dbmodels.Host
	if err := db.Preload("Groups").Preload("Groups.ACLs").Where("id = ?", hostID).First(&host).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, fmt.Errorf("%w: the host (id %d) was removed", errAccessRevoked, hostID)
		}
		return false, err
	}
	switch action := checkACLs(user, host, aclCheckCmd); action {
	case string(dbmodels.ACLActionAllow):
		return true, nil
	case string(dbmodels.ACLActionDeny):
		return false, nil
	default:
		return false, fmt.Errorf("invalid ACL action: %q", action)
	}
}

// checkAccess checks again that the user of a connection, authenticated
// with the key keyID, can reach the hosts (a target and its hops). The error
// wraps errAccessRevoked if the access was revoked.
func checkAccess(db *gorm.DB, aclCheckCmd string, userID, keyID uint, hostIDs []uint) error {
	if _, err := loadConnUser(db, userID, keyID); err != nil {
		return err
	}
	for _, hostID := range hostIDs {
		allowed, err := aclAllows(db, aclCheckCmd, userID, hostID)
		if err != nil {
			return err
		}
		if !allowed {
			return fmt.Errorf("%w: the ACLs no longer allow the host (id %d)", errAccessRevoked, hostID)
		}
	}
	return nil
}

// watchAccess calls check every interval until stop is closed, and revoke
// (once, then returns) when check returns an error wrapping errAccessRevoked.
// The other errors (database unavailable...) are logged and the connection
// kept: they don't tell that the access was revoked.
func watchAccess(interval time.Duration, stop <-chan struct{}, check func() error, revoke func(error)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			err := check()
			switch {
			case err == nil:
			case errors.Is(err, errAccessRevoked):
				revoke(err)
				return
			default:
				log.Printf("warning: can't check the access of an open session: %v", err)
			}
		}
	}
}
