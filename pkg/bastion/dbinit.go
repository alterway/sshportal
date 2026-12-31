package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/alterway/sshportal/pkg/crypto"
	"github.com/alterway/sshportal/pkg/dbmodels"

	gormigrate "github.com/go-gormigrate/gormigrate/v2"
	ssh "golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

const (
	UserAdmin      = "admin"
	UserDefault    = "default"
	CommentDefault = "created by sshportal"
)

// LastMigrationID is the last database migration known by this instance (set
// by DBInit).
var LastMigrationID string

// databaseMigrationID returns the last migration applied to the database
// (possibly by a newer instance): the greatest numeric ID.
func databaseMigrationID(db *gorm.DB) (string, error) {
	var ids []string
	if err := db.Table("migrations").Pluck("id", &ids).Error; err != nil {
		return "", err
	}
	last, lastNum := "", -1
	for _, id := range ids {
		if num, err := strconv.Atoi(id); err == nil && num > lastNum {
			last, lastNum = id, num
		}
	}
	return last, nil
}

// Old migrations have been removed in v1.31.0
// Upgrading from a very old release is not supported
func checkUpgradePath(db *gorm.DB) error {
	var total int64
	if err := db.Table("migrations").Count(&total).Error; err != nil || total == 0 {
		return nil
	}

	var found int64
	if err := db.Table("migrations").Where("id = 32").Count(&found).Error; err != nil {
		return nil
	}

	if found == 0 {
		return fmt.Errorf("this upgrade path is not possible. Please upgrade first to 1.29.0")
	}
	return nil
}

// DBInit migrates the database and closes the sessions left active by a
// previous run of node (see closeNodeActiveSessions). inviteDisabled tells
// whether the invitations are disabled on this instance (--disable-invite), for
// the creation of the first admin.
func DBInit(db *gorm.DB, aesKey, node string, inviteDisabled bool) error {
	log.SetOutput(io.Discard)
	log.SetOutput(os.Stderr)

	migrations := []*gormigrate.Migration{
		{
			ID: "33",
			Migrate: func(tx *gorm.DB) error {

				if err := checkUpgradePath(tx); err != nil {
					log.Printf("error: %v", err)
					os.Exit(1)
				}

				var count int64
				if err := db.Table("ssh_keys").Where("name = ?", UserDefault).Count(&count).Error; err != nil {
					return err
				}

				// Starting with v1.29, When --aes-key is provided, SSHportal will re-encrypt all secret fields in DB
				// that have either been encrypted with deprecated cipher (CFB) or was left in plaintext
				if aesKey != "" && count != 0 {
					if err := MigrateToGCMCipher(tx, aesKey); err != nil {
						return err
					}
				}

				if err := migrateToGormV2(tx); err != nil {
					return err
				}

				// Use AutoMigrate to recreate them with CASCADE enabled
				return tx.AutoMigrate(
					&dbmodels.SSHKey{},
					&dbmodels.Host{},
					&dbmodels.UserKey{},
					&dbmodels.User{},
					&dbmodels.UserGroup{},
					&dbmodels.HostGroup{},
					&dbmodels.ACL{},
					&dbmodels.Session{},
					&dbmodels.Event{},
				)
			},
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
		{
			// indexes of the sessions table (see dbmodels.Session); only the
			// missing ones, without AutoMigrate (no column change), so that
			// they can be created beforehand on a big table (e.g. online, node
			// by node on a Galera cluster)
			ID: "34",
			Migrate: func(tx *gorm.DB) error {
				return createMissingIndexes(tx, &dbmodels.Session{}, dbmodels.SessionIndexes)
			},
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
		{
			// node and client address of the sessions (see dbmodels.Session);
			// only the missing columns, without AutoMigrate, so that they can
			// be added beforehand
			ID: "35",
			Migrate: func(tx *gorm.DB) error {
				return addMissingColumns(tx, &dbmodels.Session{}, dbmodels.SessionNewColumns)
			},
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
		{
			// instances sharing the database (see dbmodels.Node); a new table
			ID: "36",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&dbmodels.Node{})
			},
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
		{
			// password authentication to the hosts removed: the passwords
			// are deleted from the database (see removeHostPasswords)
			ID:       "37",
			Migrate:  removeHostPasswords,
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
		{
			// the invitation tokens are stored hashed (see hashInviteToken)
			ID:       "38",
			Migrate:  hashInviteTokens,
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
		{
			// foreign key of the hops (hosts.hop_id), missing from the
			// databases created before gorm v2 (see addHopForeignKey)
			ID:       "39",
			Migrate:  addHopForeignKey,
			Rollback: func(tx *gorm.DB) error { return fmt.Errorf("not implemented") },
		},
	}
	LastMigrationID = migrations[len(migrations)-1].ID
	m := gormigrate.New(db, gormigrate.DefaultOptions, migrations)

	// Only runs if the `migrations` table is empty (fresh install):
	// creates the final schema directly and marks "33" as already applied.
	m.InitSchema(func(tx *gorm.DB) error {
		return tx.AutoMigrate(
			&dbmodels.Setting{},
			&dbmodels.SSHKey{},
			&dbmodels.Host{},
			&dbmodels.UserKey{},
			&dbmodels.UserRole{},
			&dbmodels.User{},
			&dbmodels.UserGroup{},
			&dbmodels.HostGroup{},
			&dbmodels.ACL{},
			&dbmodels.Session{},
			&dbmodels.Event{},
			&dbmodels.Node{},
		)
	})

	if err := m.Migrate(); err != nil {
		return err
	}

	dbmodels.NewEvent("system", "migrated").Log(db)

	// the roles are used by the code: always there
	if err := ensureRoles(db, UserAdmin, "listhosts"); err != nil {
		return err
	}

	// the default objects are only created in a new database (without user,
	// so that a first start interrupted before the admin's creation is
	// completed by the next one): removed or renamed afterwards, they are
	// not created again
	var users int64
	if err := db.Table("users").Count(&users).Error; err != nil {
		return err
	}
	if users == 0 {
		if err := createDefaultObjects(db, aesKey, inviteDisabled); err != nil {
			return err
		}
	}

	// the server's identity, needed to start: created again if it is missing,
	// which changes the identity seen by the clients
	created, err := ensureSSHKey(db, "host", aesKey)
	if err != nil {
		return err
	}
	if created && users > 0 {
		log.Printf("warning: the host key of sshportal was missing, a new one was generated: the SSH clients will see a changed host key")
	}

	warnACLHostPatterns(db)

	return closeNodeActiveSessions(db, node)
}

// closeNodeActiveSessions closes the sessions left active by a previous run of
// this node: those of the other nodes sharing the database are still running.
// The sessions without node (created before migration 35, or by an older
// instance) can't be attributed and are closed too, as before.
func closeNodeActiveSessions(db *gorm.DB, node string) error {
	return db.Table("sessions").
		Where("status = ?", string(dbmodels.SessionStatusActive)).
		Where("node = ? OR node = '' OR node IS NULL", node).
		Updates(&dbmodels.Session{
			Status: string(dbmodels.SessionStatusClosed),
			ErrMsg: "sshportal was halted while the connection was still active",
		}).Error
}

func addMissingColumns(db *gorm.DB, model interface{}, fields []string) error {
	migrator := db.Migrator()
	for _, field := range fields {
		if migrator.HasColumn(model, field) {
			continue
		}
		if err := migrator.AddColumn(model, field); err != nil {
			return fmt.Errorf("add column %s: %w", field, err)
		}
	}
	return nil
}

func createMissingIndexes(db *gorm.DB, model interface{}, names []string) error {
	migrator := db.Migrator()
	for _, name := range names {
		if migrator.HasIndex(model, name) {
			continue
		}
		log.Printf("info: creating index %s (may take a while on a big table)", name)
		if err := migrator.CreateIndex(model, name); err != nil {
			return fmt.Errorf("create index %s: %w", name, err)
		}
	}
	return nil
}

func ensureRoles(db *gorm.DB, names ...string) error {
	for _, name := range names {
		role := dbmodels.UserRole{Name: name}
		if err := db.Where(&role).FirstOrCreate(&role).Error; err != nil {
			return err
		}
	}
	return nil
}

// createDefaultObjects creates the objects of a new database: the `default`
// key, user group and host group, an ACL allowing the latter to reach the
// former, and the first admin.
func createDefaultObjects(db *gorm.DB, aesKey string, inviteDisabled bool) error {
	if _, err := ensureSSHKey(db, UserDefault, aesKey); err != nil {
		return err
	}

	defaultHostGroup, err := ensureDefaultHostGroup(db)
	if err != nil {
		return err
	}

	defaultUserGroup, err := ensureDefaultUserGroup(db)
	if err != nil {
		return err
	}

	if err := ensureDefaultACL(db, defaultUserGroup, defaultHostGroup); err != nil {
		return err
	}

	return ensureAdminUser(db, defaultUserGroup, inviteDisabled)
}

// ensureSSHKey creates the key if there is none with this name, telling
// whether it did.
func ensureSSHKey(db *gorm.DB, name, aesKey string) (bool, error) {
	var count int64
	if err := db.Table("ssh_keys").Where("name = ?", name).Count(&count).Error; err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}

	key, err := crypto.NewSSHKey("ed25519", 1)
	if err != nil {
		return false, err
	}
	key.Name = name
	key.Comment = CommentDefault

	if aesKey != "" {
		if err := crypto.EncryptField(aesKey, &key.PrivKey); err != nil {
			return false, fmt.Errorf("failed to encrypt PrivKey %d: %v", key.ID, err)
		}
	}
	return true, db.Create(&key).Error
}

func ensureDefaultHostGroup(db *gorm.DB) (dbmodels.HostGroup, error) {
	group := dbmodels.HostGroup{Name: UserDefault}
	err := db.Where(&group).Attrs(dbmodels.HostGroup{Comment: CommentDefault}).FirstOrCreate(&group).Error
	return group, err
}

func ensureDefaultUserGroup(db *gorm.DB) (dbmodels.UserGroup, error) {
	group := dbmodels.UserGroup{Name: UserDefault}
	err := db.Where(&group).Attrs(dbmodels.UserGroup{Comment: CommentDefault}).FirstOrCreate(&group).Error
	return group, err
}

func ensureDefaultACL(db *gorm.DB, userGroup dbmodels.UserGroup, hostGroup dbmodels.HostGroup) error {
	var count int64
	if err := db.Table("acls").Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	acl := dbmodels.ACL{
		UserGroups: []*dbmodels.UserGroup{&userGroup},
		HostGroups: []*dbmodels.HostGroup{&hostGroup},
		Action:     "allow",
		Comment:    CommentDefault,
	}
	return db.Create(&acl).Error
}

// ensureAdminUser creates the first admin account if the users table is empty.
// With SSHPORTAL_DEFAULT_ADMIN_KEY (a public key in the authorized_keys
// format), the admin gets this key and no invitation; otherwise it gets an
// invitation token (SSHPORTAL_DEFAULT_ADMIN_INVITE_TOKEN, or a random one),
// which needs the invitations enabled.
func ensureAdminUser(db *gorm.DB, defaultUserGroup dbmodels.UserGroup, inviteDisabled bool) error {
	var count int64
	if err := db.Table("users").Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	var adminKeys []*dbmodels.UserKey
	inviteToken := "" // stored hashed: only shown in the log below
	if line := os.Getenv("SSHPORTAL_DEFAULT_ADMIN_KEY"); line != "" {
		key, err := newUserKey(line)
		if err != nil {
			return fmt.Errorf("SSHPORTAL_DEFAULT_ADMIN_KEY: %v", err)
		}
		key.Comment = CommentDefault
		adminKeys = append(adminKeys, &key)
	} else {
		if inviteDisabled {
			return fmt.Errorf("the invitations are disabled (--disable-invite): set SSHPORTAL_DEFAULT_ADMIN_KEY to the public key of the first admin")
		}
		var err error
		if inviteToken, err = randStringBytes(16); err != nil {
			return err
		}
		if t := os.Getenv("SSHPORTAL_DEFAULT_ADMIN_INVITE_TOKEN"); t != "" {
			inviteToken = t
		}
	}

	var adminRole dbmodels.UserRole
	if err := db.Where("name = ?", UserAdmin).First(&adminRole).Error; err != nil {
		return err
	}

	username := os.Getenv("USER")
	if currentUser, err := user.Current(); err == nil {
		username = currentUser.Username
	}
	username = strings.ToLower(username)
	if username == "" {
		username = "root" // fallback username
	}

	admin := dbmodels.User{
		Name:        username,
		Email:       fmt.Sprintf("%s@localhost", username),
		Comment:     CommentDefault,
		Roles:       []*dbmodels.UserRole{&adminRole},
		InviteToken: hashInviteToken(inviteToken),
		Keys:        adminKeys,
		Groups:      []*dbmodels.UserGroup{&defaultUserGroup},
	}
	if err := db.Create(&admin).Error; err != nil {
		return err
	}
	if inviteToken == "" {
		log.Printf("info: '%s' user created, with the key of SSHPORTAL_DEFAULT_ADMIN_KEY", admin.Name)
		return nil
	}
	log.Printf("info: '%s' user created. Run 'ssh localhost -p 2222 -l invite:%s' to associate your public key with this account", admin.Name, inviteToken)
	return nil
}

func randStringBytes(n int) (string, error) {
	const letterBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	b := make([]byte, n)
	for i := range b {
		r, err := rand.Int(rand.Reader, big.NewInt(int64(len(letterBytes))))
		if err != nil {
			return "", fmt.Errorf("failed to generate random string: %s", err)
		}
		b[i] = letterBytes[r.Int64()]
	}
	return string(b), nil
}

func MigrateToGCMCipher(db *gorm.DB, aesKey string) error {
	var sshKeys []*dbmodels.SSHKey

	if aesKey == "" {
		return nil
	}

	// the passwords of the hosts are not re-encrypted: they are deleted by
	// migration 37 (see removeHostPasswords)
	if err := db.Find(&sshKeys).Error; err != nil {
		return err
	}

	for _, k := range sshKeys {
		keyDecryptedWithGcm := k.PrivKey
		keyDecryptedWithCfb := ""

		if err := crypto.DecryptField(aesKey, &keyDecryptedWithGcm); err != nil {
			keyDecryptedWithCfb, err = crypto.DecryptCFBField(aesKey, k.PrivKey)

			// Impossible to decrypt with GCM or CFB but we ignore the error
			// because we don't want SSHportal to crash now
			// It will be catched by PrivateKeyFromDB() later
			if err != nil {
				log.Printf("warn(MigrateToGCMCipher): %s key can't be decrypted", k.Name)
				return nil
			}

			// Wrong AES key has been provided but we ignore the error here because
			// we don't want SSHportal to crash now.
			// It will be catched by PrivateKeyFromDB() later
			if _, err := ssh.ParsePrivateKey([]byte(keyDecryptedWithCfb)); err != nil {
				log.Printf("warn(MigrateToGCMCipher): %s key can't be decrypted with provided --aes-key ", k.Name)
				log.Printf("warn(MigrateToGCMCipher): re-encryption aborted")
				return nil
			}
		}

		// No error when decrypting with GCM and content field changed means the field
		// was already encrypted with GCM
		if keyDecryptedWithGcm != k.PrivKey {
			return nil
		}

		// Field was encrypted with CFB or is unencrypted
		// DecryptCFBField() return the field unchanged if found unencrypted
		if keyDecryptedWithCfb != "" {
			k.PrivKey = keyDecryptedWithCfb
		}

		if err := crypto.EncryptField(aesKey, &k.PrivKey); err != nil {
			return fmt.Errorf("failed to encrypt PrivKey %s: %v", k.Name, err)
		}
	}

	// We only update the DB now to prevent encryption of plaintext field with a bad
	// AES key (which could be detected too late if done in the first loop)
	err := db.Transaction(func(tx *gorm.DB) error {
		for _, k := range sshKeys {
			err := tx.Model(sshKeys).Where("id = ?", k.ID).Update("priv_key", k.PrivKey).Error
			if err != nil {
				return fmt.Errorf("failed to update SSHKey '%s' in DB | %v", k.Name, err)
			}
		}
		return nil
	})

	if err != nil {
		log.Printf("error(MigrateToGCMCipher): %v", err)
	} else {
		log.Printf("info: CFB encrypted fields have been re-encrypted with AES-GCM")
	}

	return nil
}

// removeHostPasswords deletes the passwords of the hosts (legacy password
// column and ssh://user:password@host URLs), removed hosts included: sshportal
// only connects to the hosts with a key. The column is kept, emptied, so that
// the schema and the backups don't change. A host left without key can't be
// reached until one is set (host update --key).
func removeHostPasswords(tx *gorm.DB) error {
	var hosts []*dbmodels.Host
	if err := tx.Unscoped().Select("id", "name", "password", "url", "ssh_key_id", "deleted_at").
		Where("password <> '' OR url LIKE ?", "%:%@%").Find(&hosts).Error; err != nil {
		return err
	}
	for _, host := range hosts {
		if !host.RemovePassword() {
			continue
		}
		if err := tx.Unscoped().Model(&dbmodels.Host{}).Where("id = ?", host.ID).
			Updates(map[string]interface{}{"password": host.Password, "url": host.URL}).Error; err != nil {
			return fmt.Errorf("failed to remove the password of host %q: %v", host.Name, err)
		}
		if host.DeletedAt.Valid {
			continue
		}
		if host.SSHKeyID == 0 {
			log.Printf("warning: host %q: password removed (password authentication is not supported anymore) and no key set: it can't be reached until one is set with 'host update --key'", host.Name)
		} else {
			log.Printf("warning: host %q: password removed (password authentication is not supported anymore), its key is used", host.Name)
		}
	}
	return nil
}

// addHopForeignKey creates the foreign key of hosts.hop_id (ON DELETE SET
// NULL), declared by dbmodels.Host but missing from the databases created
// before gorm v2, where deleting a host left the hosts using it as hop with a
// hop_id that designates no host. Those hop_id are emptied first (the hosts
// are then reached directly, as the previous versions silently did, while
// the connections through a hop not found are now refused): each one is
// logged, to set the right hop again with 'host update --hop'.
func addHopForeignKey(tx *gorm.DB) error {
	type orphan struct {
		ID    uint
		Name  string
		HopID uint
	}
	var orphans []orphan
	// the subquery on the same table is in a SELECT, not in the UPDATE
	// (refused by MySQL)
	if err := tx.Raw("SELECT id, name, hop_id FROM hosts WHERE hop_id IS NOT NULL AND hop_id NOT IN (SELECT id FROM hosts)").
		Scan(&orphans).Error; err != nil {
		return err
	}
	if len(orphans) > 0 {
		ids := make([]uint, 0, len(orphans))
		for _, o := range orphans {
			ids = append(ids, o.ID)
			if o.HopID != 0 {
				log.Printf("warning: host %q: its hop (id %d) does not exist, hop removed: it is now reached directly, set its hop again with 'host update --hop' if needed", o.Name, o.HopID)
			}
		}
		if err := tx.Exec("UPDATE hosts SET hop_id = NULL WHERE id IN ?", ids).Error; err != nil {
			return fmt.Errorf("failed to remove the hops not found: %w", err)
		}
	}
	if tx.Migrator().HasConstraint(&dbmodels.Host{}, "Hop") {
		return nil
	}
	if tx.Name() != "sqlite" {
		return tx.Migrator().CreateConstraint(&dbmodels.Host{}, "Hop")
	}
	// SQLite can't add a constraint: the table is recreated, copied then
	// dropped, and dropping it with the foreign keys checked would apply
	// their ON DELETE (hop_id emptied, groups of the hosts deleted...). The
	// pragma applies to a connection, outside of a transaction.
	return tx.Connection(func(conn *gorm.DB) error {
		var enabled int
		if err := conn.Raw("PRAGMA foreign_keys").Scan(&enabled).Error; err != nil {
			return err
		}
		if enabled == 1 {
			if err := conn.Exec("PRAGMA foreign_keys = OFF").Error; err != nil {
				return err
			}
			defer conn.Exec("PRAGMA foreign_keys = ON")
		}
		return conn.Migrator().CreateConstraint(&dbmodels.Host{}, "Hop")
	})
}

func migrateToGormV2(db *gorm.DB) error {
	migrator := db.Migrator()

	type HostHostGroup struct {
		HostID      uint `gorm:"primaryKey"`
		HostGroupID uint `gorm:"primaryKey"`
	}
	type UserUserRole struct {
		UserID     uint `gorm:"primaryKey"`
		UserRoleID uint `gorm:"primaryKey"`
	}
	type UserUserGroup struct {
		UserID      uint `gorm:"primaryKey"`
		UserGroupID uint `gorm:"primaryKey"`
	}
	type UserGroupACL struct {
		UserGroupID uint `gorm:"primaryKey"`
		ACLID       uint `gorm:"primaryKey"`
	}
	type HostGroupACL struct {
		HostGroupID uint `gorm:"primaryKey"`
		ACLID       uint `gorm:"primaryKey"`
	}

	joinTables := []struct {
		model     interface{}
		fieldName string
		joinModel interface{}
	}{
		{&dbmodels.Host{}, "Groups", &HostHostGroup{}},
		{&dbmodels.UserRole{}, "Users", &UserUserRole{}},
		{&dbmodels.UserGroup{}, "Users", &UserUserGroup{}},
		{&dbmodels.UserGroup{}, "ACLs", &UserGroupACL{}},
		{&dbmodels.HostGroup{}, "ACLs", &HostGroupACL{}},
	}

	for _, jt := range joinTables {
		if err := db.SetupJoinTable(jt.model, jt.fieldName, jt.joinModel); err != nil {
			return fmt.Errorf("prepareMySQLForV2: setup join table for %T.%s: %w", jt.model, jt.fieldName, err)
		}
	}

	alterations := []struct {
		model  interface{}
		fields []string
	}{
		{&dbmodels.Setting{}, []string{"ID"}},
		{&dbmodels.SSHKey{}, []string{"ID"}},
		{&dbmodels.Host{}, []string{"ID", "SSHKeyID", "HopID"}},
		{&dbmodels.UserKey{}, []string{"ID", "UserID"}},
		{&dbmodels.UserRole{}, []string{"ID"}},
		{&dbmodels.User{}, []string{"ID"}},
		{&dbmodels.UserGroup{}, []string{"ID"}},
		{&dbmodels.HostGroup{}, []string{"ID"}},
		{&dbmodels.ACL{}, []string{"ID"}},
		{&dbmodels.Session{}, []string{"ID", "UserID", "HostID"}},
		{&dbmodels.Event{}, []string{"ID", "AuthorID"}},
		{&HostHostGroup{}, []string{"HostID", "HostGroupID"}},
		{&UserUserRole{}, []string{"UserID", "UserRoleID"}},
		{&UserUserGroup{}, []string{"UserID", "UserGroupID"}},
		{&UserGroupACL{}, []string{"UserGroupID", "ACLID"}},
		{&HostGroupACL{}, []string{"HostGroupID", "ACLID"}},
	}

	for _, a := range alterations {
		for _, field := range a.fields {
			if err := migrator.AlterColumn(a.model, field); err != nil {
				return fmt.Errorf("alter %T.%s failed: %w", a.model, field, err)
			}
		}
	}

	// Clean up orphaned records before creating foreign keys
	cleanupStatements := []string{
		"UPDATE hosts SET hop_id = NULL WHERE hop_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM hosts h2 WHERE h2.id = hosts.hop_id)",
		"UPDATE hosts SET ssh_key_id = NULL WHERE ssh_key_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ssh_keys WHERE ssh_keys.id = hosts.ssh_key_id)",
		"UPDATE sessions SET user_id = NULL WHERE user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users WHERE users.id = sessions.user_id)",
		"UPDATE sessions SET host_id = NULL WHERE host_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM hosts WHERE hosts.id = sessions.host_id)",
		"UPDATE events SET author_id = NULL WHERE author_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users WHERE users.id = events.author_id)",

		"DELETE FROM user_keys WHERE NOT EXISTS (SELECT 1 FROM users WHERE users.id = user_keys.user_id)",

		"DELETE FROM host_host_groups WHERE NOT EXISTS (SELECT 1 FROM hosts WHERE hosts.id = host_host_groups.host_id)",
		"DELETE FROM host_host_groups WHERE NOT EXISTS (SELECT 1 FROM host_groups WHERE host_groups.id = host_host_groups.host_group_id)",

		"DELETE FROM user_user_roles WHERE NOT EXISTS (SELECT 1 FROM users WHERE users.id = user_user_roles.user_id)",
		"DELETE FROM user_user_roles WHERE NOT EXISTS (SELECT 1 FROM user_roles WHERE user_roles.id = user_user_roles.user_role_id)",

		"DELETE FROM user_user_groups WHERE NOT EXISTS (SELECT 1 FROM users WHERE users.id = user_user_groups.user_id)",
		"DELETE FROM user_user_groups WHERE NOT EXISTS (SELECT 1 FROM user_groups WHERE user_groups.id = user_user_groups.user_group_id)",

		"DELETE FROM user_group_acls WHERE NOT EXISTS (SELECT 1 FROM user_groups WHERE user_groups.id = user_group_acls.user_group_id)",
		"DELETE FROM user_group_acls WHERE NOT EXISTS (SELECT 1 FROM acls WHERE acls.id = user_group_acls.acl_id)",

		"DELETE FROM host_group_acls WHERE NOT EXISTS (SELECT 1 FROM host_groups WHERE host_groups.id = host_group_acls.host_group_id)",
		"DELETE FROM host_group_acls WHERE NOT EXISTS (SELECT 1 FROM acls WHERE acls.id = host_group_acls.acl_id)",
	}

	for _, stmt := range cleanupStatements {
		if err := db.Exec(stmt).Error; err != nil {
			log.Printf("warn: failed to clean orphaned records for mysql: %v", err)
		}
	}

	return nil
}
