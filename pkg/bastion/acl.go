package bastion

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
	"gorm.io/gorm"
)

// ACLHookTimeout is timeout for external ACL hook execution
const ACLHookTimeout = 2 * time.Second

// errACLHostPattern is returned by the shell when a host pattern is given to
// an ACL: they are not implemented, an ACL only applies to its host groups.
var errACLHostPattern = fmt.Errorf("host patterns are not implemented yet: an ACL only applies to its host groups")

// warnACLHostPatterns warns about the ACLs having a host pattern (set by an
// older version), which has no effect.
func warnACLHostPatterns(db *gorm.DB) {
	var ids []uint
	if err := db.Model(&dbmodels.ACL{}).Where("host_pattern <> ''").Pluck("id", &ids).Error; err != nil {
		log.Printf("warning: can't check the host patterns of the ACLs: %v", err)
		return
	}
	if len(ids) > 0 {
		log.Printf("warning: host patterns are not implemented yet, those of the ACLs %v have no effect (they only apply to their host groups); remove them with `acl update --unset-pattern`", ids)
	}
}

// sortACLs sorts the ACLs by decision order: the smallest weight first; at
// equal weight, deny before allow, so that a deny is always enforced; then
// by ID, so that the order never depends on the map they come from.
func sortACLs(acls []*dbmodels.ACL) {
	sort.Slice(acls, func(i, j int) bool {
		a, b := acls[i], acls[j]
		if a.Weight != b.Weight {
			return a.Weight < b.Weight
		}
		aDeny, bDeny := a.Action == string(dbmodels.ACLActionDeny), b.Action == string(dbmodels.ACLActionDeny)
		if aDeny != bDeny {
			return aDeny
		}
		return a.ID < b.ID
	})
}

func checkACLs(user dbmodels.User, host dbmodels.Host, aclCheckCmd string) string {
	currentTime := time.Now()

	// shared ACLs between user and host
	aclMap := map[uint]*dbmodels.ACL{}
	for _, userGroup := range user.Groups {
		for _, userGroupACL := range userGroup.ACLs {
			for _, hostGroup := range host.Groups {
				for _, hostGroupACL := range hostGroup.ACLs {
					if userGroupACL.ID == hostGroupACL.ID {
						if (userGroupACL.Inception == nil || currentTime.After(*userGroupACL.Inception)) &&
							(userGroupACL.Expiration == nil || currentTime.Before(*userGroupACL.Expiration)) {
							aclMap[userGroupACL.ID] = userGroupACL
						}
					}
				}
			}
		}
	}
	// host patterns (ACL.HostPattern) are not implemented: refused by the
	// shell, and warned about at startup (see warnACLHostPatterns)

	// if no shared ACL then execute ACLs hook if it exists and return its result
	if len(aclMap) == 0 {
		action, err := checkACLsHook(aclCheckCmd, string(dbmodels.ACLActionDeny), user, host)
		if err != nil {
			log.Println(err)
		}
		return action
	}

	// transform map to slice and sort it
	acls := make([]*dbmodels.ACL, 0, len(aclMap))
	for _, acl := range aclMap {
		acls = append(acls, acl)
	}
	sortACLs(acls)

	action, err := checkACLsHook(aclCheckCmd, acls[0].Action, user, host)
	if err != nil {
		log.Println(err)
	}

	return action
}

// checkACLsHook executes external command to check ACL and passes following parameters:
// $1 - SSH Portal `action` (`allow` or `deny`)
// $2 - User as JSON string
// $3 - Host as JSON string
// External program has to return `allow` or `deny` in stdout.
// In case of any error function returns `action`.
func checkACLsHook(aclCheckCmd string, action string, user dbmodels.User, host dbmodels.Host) (string, error) {
	if aclCheckCmd == "" {
		return action, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), ACLHookTimeout)
	defer cancel()

	jsonUser, err := json.Marshal(user)
	if err != nil {
		return action, err
	}

	jsonHost, err := json.Marshal(host)
	if err != nil {
		return action, err
	}

	args := []string{
		action,
		string(jsonUser),
		string(jsonHost),
	}

	cmd := exec.CommandContext(ctx, aclCheckCmd, args...)
	out, err := cmd.Output()
	if err != nil {
		return action, err
	}

	if ctx.Err() == context.DeadlineExceeded {
		return action, fmt.Errorf("external ACL hook command timed out")
	}

	outStr := strings.TrimSuffix(string(out), "\n")

	switch outStr {
	case string(dbmodels.ACLActionAllow):
		return string(dbmodels.ACLActionAllow), nil
	case string(dbmodels.ACLActionDeny):
		return string(dbmodels.ACLActionDeny), nil
	default:
		return action, fmt.Errorf("acl-check-cmd wrong output '%s'", outStr)
	}
}
