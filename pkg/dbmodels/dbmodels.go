package dbmodels // import "github.com/alterway/sshportal/pkg/dbmodels"

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

type Config struct {
	SSHKeys    []*SSHKey    `json:"keys"`
	Hosts      []*Host      `json:"hosts"`
	UserKeys   []*UserKey   `json:"user_keys"`
	Users      []*User      `json:"users"`
	UserGroups []*UserGroup `json:"user_groups"`
	HostGroups []*HostGroup `json:"host_groups"`
	ACLs       []*ACL       `json:"acls"`
	Settings   []*Setting   `json:"settings"`
	Events     []*Event     `json:"events"`
	Sessions   []*Session   `json:"sessions"`
	Date       time.Time    `json:"date"`
}

type Setting struct {
	gorm.Model
	Name  string `valid:"required" gorm:"index:uix_settings_name,unique"`
	Value string `valid:"required"`
}

// SSHKey defines a ssh client key (used by sshportal to connect to remote hosts)
type SSHKey struct {
	gorm.Model
	Name        string  `valid:"required,length(1|255),unix_user" gorm:"index:uix_keys_name,unique"`
	Type        string  `valid:"required"`
	Length      uint    `valid:"required"`
	Fingerprint string  `valid:"optional"`
	PrivKey     string  `sql:"size:5000" valid:"required"`
	PubKey      string  `sql:"size:1000" valid:"optional"`
	Hosts       []*Host `gorm:"ForeignKey:SSHKeyID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;"`
	Comment     string  `valid:"optional"`
}

type Host struct {
	gorm.Model
	Name     string       `gorm:"index:uix_hosts_name,unique;type:varchar(255)" valid:"required,length(1|255)"`
	Addr     string       `valid:"optional"` // legacy, replaced by URL
	User     string       `valid:"optional"` // legacy, replaced by URL
	Password string       `valid:"optional"` // legacy, no longer used: password authentication was removed (emptied by migration 37, see RemovePassword)
	URL      string       `valid:"optional"`
	SSHKey   *SSHKey      `gorm:"ForeignKey:SSHKeyID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;"` // SSHKey used to connect by the client
	SSHKeyID uint         `gorm:"index;default:NULL"`
	HostKey  []byte       `sql:"size:1000" valid:"optional"`
	Groups   []*HostGroup `gorm:"many2many:host_host_groups;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Comment  string       `valid:"optional"`
	Logging  string       `valid:"optional,host_logging_mode"`
	Hop      *Host        `gorm:"ForeignKey:HopID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;"`
	HopID    uint         `gorm:"default:NULL"`
}

// UserKey defines a user public key used by sshportal to identify the user
type UserKey struct {
	gorm.Model
	Key           []byte `sql:"size:1000" valid:"length(1|1000)"`
	AuthorizedKey string `sql:"size:1000" valid:"required,length(1|1000)"`
	UserID        uint   ``
	User          *User  `gorm:"ForeignKey:UserID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Comment       string `valid:"optional"`
}

type UserRole struct {
	gorm.Model
	Name  string  `valid:"required,length(1|255),unix_user"`
	Users []*User `gorm:"many2many:user_user_roles;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
}

type User struct {
	gorm.Model
	Roles       []*UserRole  `gorm:"many2many:user_user_roles;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Email       string       `valid:"required,email"`
	Name        string       `valid:"required,length(1|255),unix_user" gorm:"index:uix_users_name,unique"`
	Keys        []*UserKey   `gorm:"ForeignKey:UserID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Groups      []*UserGroup `gorm:"many2many:user_user_groups;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Comment     string       `valid:"optional"`
	InviteToken string       `valid:"optional,length(10|80)"` // stored hashed (sha256:<hex>) since migration 38
}

type UserGroup struct {
	gorm.Model
	Name    string  `valid:"required,length(1|255),unix_user" gorm:"index:uix_usergroups_name,unique"`
	Users   []*User `gorm:"many2many:user_user_groups;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	ACLs    []*ACL  `gorm:"many2many:user_group_acls;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Comment string  `valid:"optional"`
}

type HostGroup struct {
	gorm.Model
	Name    string  `valid:"required,length(1|255),unix_user" gorm:"index:uix_hostgroups_name,unique"`
	Hosts   []*Host `gorm:"many2many:host_host_groups;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	ACLs    []*ACL  `gorm:"many2many:host_group_acls;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	Comment string  `valid:"optional"`
}

type ACL struct {
	gorm.Model
	HostGroups  []*HostGroup `gorm:"many2many:host_group_acls;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	UserGroups  []*UserGroup `gorm:"many2many:user_group_acls;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;"`
	HostPattern string       `valid:"optional"`
	Action      string       `valid:"required"`
	Weight      uint         ``
	Comment     string       `valid:"optional"`
	Inception   *time.Time
	Expiration  *time.Time
}

// Session indexes: the sessions table grows with every connection, so that
// the queries on it must not scan it (startup closing of the active sessions,
// cleanup of the closed ones, listing by date); created by migration 34 on
// existing databases (unless already there, so that they can be created
// beforehand without locking a big table, see SessionIndexes).
type Session struct {
	// gorm.Model's fields, to index CreatedAt
	ID        uint           `gorm:"primarykey"`
	CreatedAt time.Time      `gorm:"index"`
	UpdatedAt time.Time      ``
	DeletedAt gorm.DeletedAt `gorm:"index"`
	StoppedAt *time.Time     `gorm:"index;index:idx_sessions_status_stopped_at,priority:2" valid:"optional"`
	// size: the varchar(255) of the databases created by gorm v1 (an indexed
	// string without size would be a varchar(191) with MySQL)
	Status  string `gorm:"size:255;index:idx_sessions_status_stopped_at,priority:1" valid:"required"`
	User    *User  `gorm:"ForeignKey:UserID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;"`
	Host    *Host  `gorm:"ForeignKey:HostID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;"`
	UserID  uint   `valid:"optional" gorm:"default:NULL"`
	HostID  uint   `valid:"optional" gorm:"default:NULL"`
	ErrMsg  string `valid:"optional"`
	Comment string `valid:"optional"`
	// Node is the name of the sshportal instance which handles the session
	// (several instances can share the database), and ClientAddr the address
	// of the client; both added by migration 35, empty on the older sessions.
	// Not indexed: the startup closing of the node's active sessions goes
	// through idx_sessions_status_stopped_at.
	Node       string `gorm:"size:255" valid:"optional"`
	ClientAddr string `gorm:"size:255" valid:"optional"`
}

// Node is an sshportal instance using the database (several instances can
// share it): registered at its startup, LastSeenAt updated periodically by its
// heartbeat (an instance not seen for a while is stopped); created by
// migration 36.
type Node struct {
	ID        uint `gorm:"primarykey"`
	CreatedAt time.Time
	UpdatedAt time.Time
	// the --node-name of the instance
	Name    string `gorm:"size:255;uniqueIndex:uix_nodes_name" valid:"required"`
	Version string `gorm:"size:255" valid:"optional"`
	GitSha  string `gorm:"size:255" valid:"optional"`
	// last database migration known by the instance
	Migration  string    `gorm:"size:255" valid:"optional"`
	BindAddr   string    `gorm:"size:255" valid:"optional"`
	StartedAt  time.Time `valid:"optional"`
	LastSeenAt time.Time `gorm:"index" valid:"optional"`
}

// FullVersion is the version and git commit of the node, compared between
// the nodes (a local build has no version).
func (n Node) FullVersion() string {
	return fmt.Sprintf("%s (%s)", n.Version, n.GitSha)
}

// SessionNewColumns are the columns of the sessions table added by migration
// 35 (see Session).
var SessionNewColumns = []string{"Node", "ClientAddr"}

// SessionIndexes are the indexes of the sessions table, by name (see Session).
var SessionIndexes = []string{
	"idx_sessions_created_at",
	"idx_sessions_deleted_at",
	"idx_sessions_stopped_at",
	"idx_sessions_status_stopped_at",
}

type Event struct {
	gorm.Model
	Author   *User                  `gorm:"ForeignKey:AuthorID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;"`
	AuthorID uint                   `valid:"optional" gorm:"default:NULL"`
	Domain   string                 `valid:"required"`
	Action   string                 `valid:"required"`
	Entity   string                 `valid:"optional"`
	Args     []byte                 `sql:"size:10000" valid:"optional,length(1|10000)" json:"-"`
	ArgsMap  map[string]interface{} `gorm:"-" json:"Args"`
}

type SessionStatus string

const (
	SessionStatusUnknown SessionStatus = "unknown"
	SessionStatusActive  SessionStatus = "active"
	SessionStatusClosed  SessionStatus = "closed"
)

type ACLAction string

const (
	ACLActionAllow ACLAction = "allow"
	ACLActionDeny  ACLAction = "deny"
)

type BastionScheme string

const (
	BastionSchemeSSH BastionScheme = "ssh"
)

// Generic Helper

func GenericNameOrID(db *gorm.DB, identifiers []string) *gorm.DB {
	var ids []string
	var names []string
	for _, s := range identifiers {
		if _, err := strconv.Atoi(s); err == nil {
			ids = append(ids, s)
		} else {
			names = append(names, s)
		}
	}
	if len(ids) > 0 && len(names) > 0 {
		return db.Where("id IN (?)", ids).Or("name IN (?)", names)
	} else if len(ids) > 0 {
		return db.Where("id IN (?)", ids)
	}
	return db.Where("name IN (?)", names)
}

// Host helpers

func (host *Host) DialAddr() string {
	return fmt.Sprintf("%s:%d", host.Hostname(), host.Port())
}
func (host *Host) String() string {
	if host.URL != "" {
		return host.URL
	} else if host.Addr != "" { // to be removed in a future version in favor of URL
		return fmt.Sprintf("ssh://%s@%s", host.User, host.Addr)
	}
	return ""
}
func (host *Host) Scheme() BastionScheme {
	if host.URL != "" {
		u, err := url.Parse(host.URL)
		if err != nil {
			return BastionSchemeSSH
		}
		return BastionScheme(u.Scheme)
	} else if host.Addr != "" {
		return BastionSchemeSSH
	}
	return ""
}
func (host *Host) Hostname() string {
	if host.URL != "" {
		u, err := url.Parse(host.URL)
		if err != nil {
			return ""
		}
		return u.Hostname()
	} else if host.Addr != "" { // to be removed in a future version in favor of URL
		return strings.Split(host.Addr, ":")[0]
	}
	return ""
}
func (host *Host) Username() string {
	if host.URL != "" {
		u, err := url.Parse(host.URL)
		if err != nil {
			return "root"
		}
		if u.User != nil {
			return u.User.Username()
		}
	} else if host.User != "" { // to be removed in a future version in favor of URL
		return host.User
	}
	return "root"
}

// RemovePassword removes the password of the host, from the legacy Password
// field and from the URL (ssh://user:password@host), since sshportal only
// connects to the hosts with a key. It returns whether the host had one; an
// unparsable URL is left unchanged.
func (host *Host) RemovePassword() bool {
	changed := false
	if host.Password != "" {
		host.Password = ""
		changed = true
	}
	if host.URL != "" {
		u, err := url.Parse(host.URL)
		if err == nil && u.User != nil {
			if _, set := u.User.Password(); set {
				u.User = url.User(u.User.Username())
				host.URL = u.String()
				changed = true
			}
		}
	}
	return changed
}
func (host *Host) Port() uint64 {
	var portString string
	if host.URL != "" {
		u, err := url.Parse(host.URL)
		if err != nil {
			goto defaultPort
		}
		portString = u.Port()
	} else if host.Addr != "" { // to be removed in a future version in favor of URL
		portString = strings.Split(host.Addr, ":")[1]
	}
	if portString != "" {
		port, err := strconv.ParseUint(portString, 10, 64)
		if err != nil {
			goto defaultPort
		}
		return port
	}
defaultPort:
	switch host.Scheme() {
	case BastionSchemeSSH:
		return 22
	default:
		return 0
	}
}
func HostsPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("Groups").Preload("SSHKey")
}
func HostsByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return GenericNameOrID(db, identifiers)
}
func HostByName(db *gorm.DB, name string) (*Host, error) {
	var host Host
	db.Preload("SSHKey").Where("name = ?", name).Find(&host)
	if host.Name == "" {
		return nil, fmt.Errorf("no such target: %q", name)
	}
	return &host, nil
}

func (host *Host) ClientConfig(hk ssh.HostKeyCallback) (*ssh.ClientConfig, error) {
	config := ssh.ClientConfig{
		User:            host.Username(),
		HostKeyCallback: hk,
		Auth:            []ssh.AuthMethod{},
	}
	if host.SSHKey != nil {
		signer, err := ssh.ParsePrivateKey([]byte(host.SSHKey.PrivKey))
		if err != nil {
			return nil, err
		}
		config.Auth = append(config.Auth, ssh.PublicKeys(signer))
	}
	if len(config.Auth) == 0 {
		return nil, fmt.Errorf("no key set for host %q (password authentication is not supported)", host.Name)
	}
	return &config, nil
}

// SSHKey helpers

func SSHKeysPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("Hosts")
}
func SSHKeysByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return GenericNameOrID(db, identifiers)
}

// HostGroup helpers

func HostGroupsPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("ACLs").Preload("Hosts")
}
func HostGroupsByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return GenericNameOrID(db, identifiers)
}

// UserGroup helpers

func UserGroupsPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("ACLs").Preload("Users")
}
func UserGroupsByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return GenericNameOrID(db, identifiers)
}

// User helpers

func UsersPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("Groups").Preload("Keys").Preload("Roles")
}
func UsersByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	var ids []string
	var names []string
	for _, s := range identifiers {
		if _, err := strconv.Atoi(s); err == nil {
			ids = append(ids, s)
		} else {
			names = append(names, s)
		}
	}
	if len(ids) > 0 && len(names) > 0 {
		db.Where("id IN (?)", identifiers).Or("email IN (?)", identifiers).Or("name IN (?)", identifiers)
	} else if len(ids) > 0 {
		return db.Where("id IN (?)", ids)
	}
	return db.Where("email IN (?)", identifiers).Or("name IN (?)", identifiers)
}
func (u *User) HasRole(name string) bool {
	for _, role := range u.Roles {
		if role.Name == name {
			return true
		}
	}
	return false
}
func (u *User) CheckRoles(names []string) error {
	for _, name := range names {
		if u.HasRole(name) {
			return nil
		}
	}
	return fmt.Errorf("you don't have permission to access this feature (requires any of these roles: '%s')", strings.Join(names, "', '"))
}

// ACL helpers

func ACLsPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("UserGroups").Preload("HostGroups")
}
func ACLsByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return db.Where("id IN (?)", identifiers)
}

// UserKey helpers

func UserKeysPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("User")
}
func UserKeysByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return db.Where("id IN (?)", identifiers)
}
func UserKeysByUserID(db *gorm.DB, identifiers []string) *gorm.DB {
	return db.Where("user_id IN (?)", identifiers)
}

// UserRole helpers

func UserRolesByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return GenericNameOrID(db, identifiers)
}

// Session helpers

func SessionsPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("User").Preload("Host")
}
func SessionsByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return db.Where("id IN (?)", identifiers)
}

// Events helpers

func EventsPreload(db *gorm.DB) *gorm.DB {
	return db.Preload("Author")
}
func EventsByIdentifiers(db *gorm.DB, identifiers []string) *gorm.DB {
	return db.Where("id IN (?)", identifiers)
}

func NewEvent(domain, action string) *Event {
	return &Event{
		Domain:  domain,
		Action:  action,
		ArgsMap: map[string]interface{}{},
	}
}

func (e *Event) String() string {
	return fmt.Sprintf("%s %s %s %s", e.Domain, e.Action, e.Entity, string(e.Args))
}

func (e *Event) Log(db *gorm.DB) {
	if len(e.ArgsMap) > 0 {
		var err error
		if e.Args, err = json.Marshal(e.ArgsMap); err != nil {
			log.Printf("error: %v", err)
		}
	}
	log.Printf("info: %s", e)
	if err := db.Create(e).Error; err != nil {
		log.Printf("warning: %v", err)
	}
}

func (e *Event) SetAuthor(user *User) *Event {
	e.AuthorID = user.ID
	return e
}

func (e *Event) SetArg(name string, value interface{}) *Event {
	e.ArgsMap[name] = value
	return e
}
