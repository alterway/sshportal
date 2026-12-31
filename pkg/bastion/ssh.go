package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/alterway/sshportal/pkg/crypto"
	"github.com/alterway/sshportal/pkg/dbmodels"

	gliderssh "github.com/tailscale/gliderssh"
	ssh "golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

type sshportalContextKey string

var authContextKey = sshportalContextKey("auth")

type authContext struct {
	message         string
	err             error
	user            dbmodels.User
	inputUsername   string
	db              *gorm.DB
	userKey         dbmodels.UserKey
	logsLocation    string
	aclCheckCmd     string
	aesKey          string
	dbDriver, dbURL string
	bindAddr        string
	nodeName        string
	inviteDisabled  bool
	// inviteKey is the key of a client authenticated with an invitation,
	// linked to its user by linkInvite once the session is opened
	inviteKey   gliderssh.PublicKey
	limiter     *AuthLimiter
	authMethod  string
	authSuccess bool
	// accessCheckInterval: period of the checks of the access of the open
	// sessions to the hosts (0: no check)
	accessCheckInterval time.Duration
}

type userType string

const (
	userTypeHealthcheck userType = "healthcheck"
	userTypeBastion     userType = "bastion"
	userTypeInvite      userType = "invite"
	userTypeShell       userType = "shell"
)

func (c authContext) userType() userType {
	switch {
	case c.inputUsername == "healthcheck":
		return userTypeHealthcheck
	case c.inputUsername == c.user.Name || c.inputUsername == c.user.Email:
		return userTypeShell
	case strings.HasPrefix(c.inputUsername, "invite:"):
		return userTypeInvite
	default:
		return userTypeBastion
	}
}

func dynamicHostKey(db *gorm.DB, host *dbmodels.Host) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if len(host.HostKey) == 0 {
			log.Println("Discovering host fingerprint...")
			return db.Model(host).Update("HostKey", key.Marshal()).Error
		}

		if !bytes.Equal(host.HostKey, key.Marshal()) {
			return fmt.Errorf("ssh: host key mismatch")
		}
		return nil
	}
}

var DefaultChannelHandler gliderssh.ChannelHandler = func(srv *gliderssh.Server, conn *ssh.ServerConn, newChan ssh.NewChannel, ctx gliderssh.Context) {}

func ChannelHandler(srv *gliderssh.Server, conn *ssh.ServerConn, newChan ssh.NewChannel, ctx gliderssh.Context) {
	switch newChan.ChannelType() {
	case "session":
	case "direct-tcpip":
	default:
		// TODO: handle direct-tcp (only for ssh scheme)
		if err := newChan.Reject(ssh.UnknownChannelType, "unsupported channel type"); err != nil {
			log.Printf("error: failed to reject channel: %v", err)
		}
		return
	}

	actx := ctx.Value(authContextKey).(*authContext)

	if actx.user.ID == 0 && actx.userType() != userTypeHealthcheck {
		ip, err := net.ResolveTCPAddr(conn.RemoteAddr().Network(), conn.RemoteAddr().String())
		if err == nil {
			log.Printf("Auth failed: sshUser=%q remote=%q", conn.User(), ip.IP.String())
			actx.err = fmt.Errorf("access denied")

			ch, _, err2 := newChan.Accept()
			if err2 != nil {
				return
			}
			fmt.Fprintf(ch, "error: %v\n", actx.err)
			_ = ch.Close()
			return
		}
	}
	// authenticated (the signature of the key was checked): forget the
	// failures of the address (keys of an agent tried before the right one)
	actx.limiter.Success(remoteIP(conn.RemoteAddr()))

	switch actx.userType() {
	case userTypeBastion:
		log.Printf("New connection(bastion): sshUser=%q remote=%q local=%q dbUser=id:%d,email:%s", conn.User(), conn.RemoteAddr(), conn.LocalAddr(), actx.user.ID, actx.user.Email)
		host, err := dbmodels.HostByName(actx.db, actx.inputUsername)
		if err != nil {
			ch, _, err2 := newChan.Accept()
			if err2 != nil {
				return
			}
			fmt.Fprintf(ch, "error: %v\n", err)
			// FIXME: force close all channels
			_ = ch.Close()
			return
		}

		switch host.Scheme() {
		case dbmodels.BastionSchemeSSH:
			sessionConfigs := make([]sessionConfig, 0)
			currentHost := host
			visited := map[uint]bool{}
			var hostIDs []uint // the host and its hops, checked again while the session is open
			for currentHost != nil {
				visited[currentHost.ID] = true
				hostIDs = append(hostIDs, currentHost.ID)
				clientConfig, err2 := bastionClientConfig(ctx, currentHost)
				if err2 != nil {
					ch, _, err3 := newChan.Accept()
					if err3 != nil {
						return
					}
					fmt.Fprintf(ch, "error: %v\n", err2)
					// FIXME: force close all channels
					_ = ch.Close()
					return
				}
				sessionConfigs = append([]sessionConfig{{
					Addr:         currentHost.DialAddr(),
					ClientConfig: clientConfig,
					LogsLocation: actx.logsLocation,
					LoggingMode:  currentHost.Logging,
				}}, sessionConfigs...)
				if currentHost.HopID == 0 {
					currentHost = nil
					continue
				}
				// a hop that cannot be found (or a loop of hops) refuses the
				// connection: going on directly to the host would bypass the
				// bastion the hop stands for
				hop, err2 := hopOf(actx.db, currentHost, visited)
				if err2 != nil {
					log.Printf("Error: connection refused: sshUser=%q remote=%q host=%q: %v", conn.User(), conn.RemoteAddr(), host.Name, err2)
					ch, _, err3 := newChan.Accept()
					if err3 != nil {
						return
					}
					fmt.Fprintf(ch, "error: %v\n", err2)
					_ = ch.Close()
					return
				}
				currentHost = hop
			}

			sess := dbmodels.Session{
				UserID:     actx.user.ID,
				HostID:     host.ID,
				Status:     string(dbmodels.SessionStatusActive),
				Node:       actx.nodeName,
				ClientAddr: conn.RemoteAddr().String(),
			}
			if err = actx.db.Create(&sess).Error; err != nil {
				ch, _, err2 := newChan.Accept()
				if err2 != nil {
					return
				}
				fmt.Fprintf(ch, "error: %v\n", err)
				_ = ch.Close()
				return
			}
			go func() {
				// the access is checked again while the session is open: a
				// user or key removed, or ACLs no longer allowing the host
				// (expired, changed, user or host out of the groups), close
				// the connection
				stop := make(chan struct{})
				var (
					revokedMu sync.Mutex
					revoked   error
				)
				if actx.accessCheckInterval > 0 {
					userID, keyID := actx.user.ID, actx.userKey.ID
					go watchAccess(actx.accessCheckInterval, stop,
						func() error { return checkAccess(actx.db, actx.aclCheckCmd, userID, keyID, hostIDs) },
						func(reason error) {
							log.Printf("Session %v closed: sshUser=%q remote=%q host=%q: %v", sess.ID, conn.User(), conn.RemoteAddr(), host.Name, reason)
							revokedMu.Lock()
							revoked = reason
							revokedMu.Unlock()
							_ = conn.Close()
						})
				}

				err := multiChannelHandler(conn, newChan, ctx, sessionConfigs, sess.ID)
				close(stop)
				revokedMu.Lock()
				if revoked != nil {
					err = revoked
				}
				revokedMu.Unlock()
				if err != nil {
					log.Printf("Error on session %v: %v", sess.ID, err)
				}

				now := time.Now()
				sessUpdate := dbmodels.Session{
					Status:    string(dbmodels.SessionStatusClosed),
					ErrMsg:    fmt.Sprintf("%v", err),
					StoppedAt: &now,
				}
				if err == nil {
					sessUpdate.ErrMsg = ""
				}
				actx.db.Model(&sess).Updates(&sessUpdate)
			}()
		default:
			ch, _, err2 := newChan.Accept()
			if err2 != nil {
				return
			}
			fmt.Fprintf(ch, "error: unknown bastion scheme: %q\n", host.Scheme())
			// FIXME: force close all channels
			_ = ch.Close()
		}
	default: // shell
		DefaultChannelHandler(srv, conn, newChan, ctx)
	}
}

// hopOf returns the hop of host (host.HopID != 0), with its SSH key. visited
// holds the IDs of the hosts already in the chain: a hop among them is a loop.
func hopOf(db *gorm.DB, host *dbmodels.Host, visited map[uint]bool) (*dbmodels.Host, error) {
	if visited[host.HopID] {
		return nil, fmt.Errorf("loop in the hops of host %q (hop id %d)", host.Name, host.HopID)
	}
	var hop dbmodels.Host
	res := db.Preload("SSHKey").Where("id = ?", host.HopID).Limit(1).Find(&hop)
	if res.Error != nil {
		return nil, fmt.Errorf("hop of host %q: %w", host.Name, res.Error)
	}
	if res.RowsAffected == 0 {
		return nil, fmt.Errorf("hop of host %q not found (hop id %d)", host.Name, host.HopID)
	}
	return &hop, nil
}

func bastionClientConfig(ctx gliderssh.Context, host *dbmodels.Host) (*ssh.ClientConfig, error) {
	actx := ctx.Value(authContextKey).(*authContext)

	if host.SSHKey != nil {
		if err := crypto.DecryptField(actx.aesKey, &host.SSHKey.PrivKey); err != nil {
			return nil, err
		}
	}

	clientConfig, err := host.ClientConfig(dynamicHostKey(actx.db, host))
	if err != nil {
		return nil, err
	}

	allowed, err := aclAllows(actx.db, actx.aclCheckCmd, actx.user.ID, host.ID)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("you don't have permission to that host")
	}
	return clientConfig, nil
}

func ShellHandler(s gliderssh.Session, version, gitSha, gitTag string) {
	actx := s.Context().Value(authContextKey).(*authContext)
	if actx.userType() != userTypeHealthcheck {
		log.Printf("New connection(shell): sshUser=%q remote=%q local=%q command=%q dbUser=id:%d,email:%s", s.User(), s.RemoteAddr(), s.LocalAddr(), s.Command(), actx.user.ID, actx.user.Email)
	}

	if actx.err != nil {
		fmt.Fprintf(s, "error: %v\n", actx.err)
		_ = s.Exit(1)
		return
	}

	if actx.userType() == userTypeInvite {
		if err := linkInvite(actx); err != nil {
			fmt.Fprintf(s, "error: %v\n", err)
			_ = s.Exit(1)
			return
		}
		actx.message = fmt.Sprintf("Welcome %s!\n\nYour key is now associated with the user %q.\n", actx.user.Name, actx.user.Email)
	}

	if actx.message != "" {
		fmt.Fprint(s, actx.message)
	}

	switch actx.userType() {
	case userTypeHealthcheck:
		fmt.Fprintln(s, "OK")
		return
	case userTypeShell:
		if err := shell(s, version, gitSha, gitTag); err != nil {
			fmt.Fprintf(s, "error: %v\n", err)
			_ = s.Exit(1)
		}
		return
	case userTypeInvite:
		// do nothing (message was printed at the beginning of the function)
		return
	}
	panic("should not happen")
}

// AuthConfig holds the server settings used by the authentication handlers
// and the sessions.
type AuthConfig struct {
	LogsLocation   string
	ACLCheckCmd    string
	AESKey         string
	DBDriver       string
	DBURL          string
	BindAddr       string
	NodeName       string
	InviteDisabled bool
	// Limiter bans the addresses with too many authentication failures
	// (nil: no limit).
	Limiter *AuthLimiter
	// AccessCheckInterval: period of the checks of the access of the open
	// sessions to the hosts (0: no check)
	AccessCheckInterval time.Duration
}

func newAuthContext(db *gorm.DB, cfg AuthConfig, ctx gliderssh.Context, authMethod string) *authContext {
	actx := &authContext{
		db:             db,
		inputUsername:  ctx.User(),
		logsLocation:   cfg.LogsLocation,
		aclCheckCmd:    cfg.ACLCheckCmd,
		aesKey:         cfg.AESKey,
		dbDriver:       cfg.DBDriver,
		dbURL:          cfg.DBURL,
		bindAddr:       cfg.BindAddr,
		nodeName:       cfg.NodeName,
		inviteDisabled: cfg.InviteDisabled,
		limiter:        cfg.Limiter,
		authMethod:     authMethod,

		accessCheckInterval: cfg.AccessCheckInterval,
	}
	ctx.SetValue(authContextKey, actx)
	return actx
}

// errAuthRejected is returned to the SSH library for a rejected key: the
// client then tries its next key, and sees "Permission denied" at the end.
var errAuthRejected = fmt.Errorf("authentication rejected")

// authFailed logs a rejected authentication, in a format usable by fail2ban,
// and counts it for the ban of the address.
func authFailed(cfg AuthConfig, ctx gliderssh.Context, reason string) {
	ip := remoteIP(ctx.RemoteAddr())
	log.Printf("Auth failed: sshUser=%q remote=%q reason=%q", ctx.User(), ip, reason)
	cfg.Limiter.Failure(ip)
}

// RefuseBannedConns closes at once the connections of the banned addresses.
func RefuseBannedConns(limiter *AuthLimiter) gliderssh.ConnCallback {
	return func(ctx gliderssh.Context, conn net.Conn) net.Conn {
		if limiter.Banned(remoteIP(conn.RemoteAddr())) {
			return nil
		}
		return conn
	}
}

// PasswordAuthHandler only accepts the healthcheck user: password
// authentication is refused to everyone else.
func PasswordAuthHandler(db *gorm.DB, cfg AuthConfig) gliderssh.PasswordHandler {
	return func(ctx gliderssh.Context, pass string) bool {
		if cfg.Limiter.Banned(remoteIP(ctx.RemoteAddr())) {
			return false
		}
		actx := newAuthContext(db, cfg, ctx, "password")
		actx.authSuccess = actx.userType() == userTypeHealthcheck
		if !actx.authSuccess {
			authFailed(cfg, ctx, "password authentication refused")
		}
		return actx.authSuccess
	}
}

func PrivateKeyFromDB(db *gorm.DB, aesKey string) func(*gliderssh.Server) error {
	return func(srv *gliderssh.Server) error {
		var key dbmodels.SSHKey
		if err := dbmodels.SSHKeysByIdentifiers(db, []string{"host"}).First(&key).Error; err != nil {
			return err
		}
		if err := crypto.DecryptField(aesKey, &key.PrivKey); err != nil {
			log.Printf("error: key seems encrypted but incorrect --aes-key has been provided")
			return fmt.Errorf("can't decrypt '%s' private Key: %v", key.Name, err)
		}

		signer, err := ssh.ParsePrivateKey([]byte(key.PrivKey))
		if err != nil {
			log.Printf("error: key seems encrypted but incorrect --aes-key has been provided")
			return fmt.Errorf("can't parse '%s' private Key: %v", key.Name, err)
		}
		srv.AddHostKey(signer)
		return nil
	}
}

// PublicKeyAuthHandler accepts the keys of the users, and a key not yet known
// with a valid invitation (invite:<token>). Every other key is rejected, so
// that the client tries its next one and no session is opened without a known
// key; the failures are counted by cfg.Limiter.
//
// The SSH library also calls it for the keys a client only offers, before any
// signature: it must not change anything. The invitation is consumed, and the
// key linked, once the client is authenticated (see linkInvite), and a
// successful login resets the failures of its address when it opens a channel.
func PublicKeyAuthHandler(db *gorm.DB, cfg AuthConfig) gliderssh.PublicKeyHandler {
	return func(ctx gliderssh.Context, key gliderssh.PublicKey) error {
		if cfg.Limiter.Banned(remoteIP(ctx.RemoteAddr())) {
			return errAuthRejected
		}
		actx := newAuthContext(db, cfg, ctx, "pubkey")

		// the healthcheck user authenticates with a password
		if actx.userType() == userTypeHealthcheck {
			return errAuthRejected
		}

		// lookup user by key
		authorizedKey := string(ssh.MarshalAuthorizedKey(key))
		if err := db.Where("authorized_key = ?", authorizedKey).First(&actx.userKey).Error; err == nil {
			db.Preload("Roles").Where("id = ?", actx.userKey.UserID).First(&actx.user)
		}
		isInvite := strings.HasPrefix(actx.inputUsername, "invite:")

		if actx.user.ID == 0 {
			if !isInvite {
				authFailed(cfg, ctx, "unknown key")
				return errAuthRejected
			}
			user, err := checkInvite(actx)
			if err != nil {
				authFailed(cfg, ctx, err.Error())
				return errAuthRejected
			}
			actx.user = user
			actx.inviteKey = key
		} else if actx.userType() == userTypeInvite {
			// the key already belongs to a user: linking it to another one
			// would make the login ambiguous
			authFailed(cfg, ctx, fmt.Sprintf("invitation with a key already associated with user %q", actx.user.Name))
			return errAuthRejected
		}

		// the host and the ACLs are checked when the client opens a channel
		// (see ChannelHandler), once its signature is verified: not here,
		// where a client only offering a key would run the ACL checks,
		// --acl-check-cmd included, without owning the key
		actx.authSuccess = true
		return nil
	}
}

// checkInvite returns the user invited with the token of the login
// (invite:<token>), without changing anything.
func checkInvite(actx *authContext) (dbmodels.User, error) {
	var user dbmodels.User
	if actx.inviteDisabled {
		return user, fmt.Errorf("invitations disabled")
	}
	inputToken := strings.TrimPrefix(actx.inputUsername, "invite:")
	if inputToken == "" {
		return user, fmt.Errorf("empty invitation token")
	}
	if err := actx.db.Where("invite_token = ?", hashInviteToken(inputToken)).First(&user).Error; err != nil {
		return user, fmt.Errorf("invalid invitation token")
	}
	return user, nil
}

// linkInvite links the key of an authenticated client to the user invited with
// the token of its login, and consumes the token: only once, even when several
// clients use it at the same time.
func linkInvite(actx *authContext) error {
	if actx.inviteKey == nil {
		if actx.userKey.ID != 0 {
			return nil // already linked by a previous session of this connection
		}
		return fmt.Errorf("no invitation")
	}
	userKey := dbmodels.UserKey{
		UserID:        actx.user.ID,
		Key:           actx.inviteKey.Marshal(),
		Comment:       "created by sshportal",
		AuthorizedKey: string(ssh.MarshalAuthorizedKey(actx.inviteKey)),
	}
	hashed := hashInviteToken(strings.TrimPrefix(actx.inputUsername, "invite:"))
	err := actx.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&dbmodels.User{}).
			Where("id = ? AND invite_token = ?", actx.user.ID, hashed).
			Update("invite_token", "")
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return fmt.Errorf("your invitation is invalid or was already used")
		}
		if err := checkUserKeyUnused(tx, userKey); err != nil {
			return err
		}
		return tx.Create(&userKey).Error
	})
	if err != nil {
		return err
	}
	actx.userKey = userKey
	actx.inviteKey = nil
	return nil
}
