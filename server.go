package main

import (
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"time"

	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/alterway/sshportal/pkg/bastion"

	gliderssh "github.com/tailscale/gliderssh"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
)

type serverConfig struct {
	aesKey                   string
	dbDriver, dbURL          string
	logsLocation             string
	bindAddr                 string
	nodeName                 string
	idleTimeout              time.Duration
	aclCheckCmd              string
	inviteDisabled           bool
	sessionRetentionDuration time.Duration
	sessionCleanupInterval   time.Duration
	sessionCleanupBatchSize  int
	sessionCleanupBatchPause time.Duration
}

func parseServerConfig(c *cli.Command) (*serverConfig, error) {
	ret := &serverConfig{
		aesKey:                   c.String("aes-key"),
		dbDriver:                 c.String("db-driver"),
		dbURL:                    c.String("db-conn"),
		bindAddr:                 c.String("bind-address"),
		nodeName:                 c.String("node-name"),
		logsLocation:             c.String("logs-location"),
		idleTimeout:              c.Duration("idle-timeout"),
		aclCheckCmd:              c.String("acl-check-cmd"),
		inviteDisabled:           c.Bool("disable-invite"),
		sessionRetentionDuration: c.Duration("session-retention-duration"),
		sessionCleanupInterval:   c.Duration("session-cleanup-interval"),
		sessionCleanupBatchSize:  c.Int("session-cleanup-batch-size"),
		sessionCleanupBatchPause: c.Duration("session-cleanup-batch-pause"),
	}
	switch len(ret.aesKey) {
	case 0, 16, 24, 32:
	default:
		return nil, fmt.Errorf("invalid aes key size, should be 16 or 24, 32")
	}
	if ret.nodeName == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("can't get the hostname, set --node-name: %w", err)
		}
		ret.nodeName = hostname
	}
	return ret, nil
}

func ensureLogDirectory(location string) error {
	// check for the logdir existence
	logsLocation, err := os.Stat(location)
	if err != nil {
		if os.IsNotExist(err) {
			return os.MkdirAll(location, os.ModeDir|os.FileMode(0750))
		}
		return err
	}
	if !logsLocation.IsDir() {
		return fmt.Errorf("log directory cannot be created")
	}
	return nil
}

func dbConnect(c *serverConfig, config gorm.Option) (*gorm.DB, error) {
	var dbOpen func(string) gorm.Dialector
	if c.dbDriver == "sqlite3" {
		dbOpen = sqlite.Open
	}
	if c.dbDriver == "postgres" {
		dbOpen = postgres.Open
	}

	if c.dbDriver == "mysql" {
		dbOpen = mysql.Open
	}
	return gorm.Open(dbOpen(c.dbURL), config)
}

func server(c *serverConfig) (err error) {
	// configure db logging

	db, _ := dbConnect(c, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	sqlDB, err := db.DB()

	defer func() {
		origErr := err
		err = sqlDB.Close()
		if origErr != nil {
			err = origErr
		}
	}()

	if err = sqlDB.Ping(); err != nil {
		return err
	}

	if err = bastion.DBInit(db, c.aesKey, c.nodeName, c.inviteDisabled); err != nil {
		return err
	}

	// registration of this instance in the nodes table, and its heartbeat
	if err = bastion.StartNode(db, bastion.NodeInfo{
		Name:     c.nodeName,
		Version:  GitTag,
		GitSha:   GitSha,
		BindAddr: c.bindAddr,
	}); err != nil {
		return fmt.Errorf("node registration: %w", err)
	}

	// periodic cleanup of closed sessions older than the configured retention duration
	bastion.StartSessionCleanupJob(db, bastion.SessionCleanupConfig{
		Interval:   c.sessionCleanupInterval,
		Retention:  c.sessionRetentionDuration,
		BatchSize:  c.sessionCleanupBatchSize,
		BatchPause: c.sessionCleanupBatchPause,
	})

	// create TCP listening socket
	ln, err := net.Listen("tcp", c.bindAddr)
	if err != nil {
		return err
	}

	// configure server
	srv := &gliderssh.Server{
		Addr:    c.bindAddr,
		Handler: func(s gliderssh.Session) { bastion.ShellHandler(s, GitTag, GitSha, GitTag) }, // gliderssh.Server.Handler is the handler for the DefaultSessionHandler
		Version: "sshportal",
		ChannelHandlers: map[string]gliderssh.ChannelHandler{
			"default": bastion.ChannelHandler,
		},
	}

	// configure channel handler
	bastion.DefaultChannelHandler = func(srv *gliderssh.Server, conn *ssh.ServerConn, newChan ssh.NewChannel, ctx gliderssh.Context) {
		switch newChan.ChannelType() {
		case "session":
			go gliderssh.DefaultSessionHandler(srv, conn, newChan, ctx)
		case "direct-tcpip":
			go gliderssh.DirectTCPIPHandler(srv, conn, newChan, ctx)
		default:
			if err := newChan.Reject(ssh.UnknownChannelType, "unsupported channel type"); err != nil {
				log.Printf("failed to reject chan: %v", err)
			}
		}
	}

	if c.idleTimeout != 0 {
		srv.IdleTimeout = c.idleTimeout
		// gliderlabs/ssh requires MaxTimeout to be non-zero if we want to use IdleTimeout.
		// So, set it to the max value, because we don't want a max timeout.
		srv.MaxTimeout = math.MaxInt64
	}

	for _, opt := range []gliderssh.Option{
		// custom PublicKeyAuth handler
		gliderssh.PublicKeyAuth(bastion.PublicKeyAuthHandler(db, c.logsLocation, c.aclCheckCmd, c.aesKey, c.dbDriver, c.dbURL, c.bindAddr, c.nodeName, c.inviteDisabled)),
		gliderssh.PasswordAuth(bastion.PasswordAuthHandler(db, c.logsLocation, c.aclCheckCmd, c.aesKey, c.dbDriver, c.dbURL, c.bindAddr, c.nodeName, c.inviteDisabled)),
		// retrieve sshportal SSH private key from database
		bastion.PrivateKeyFromDB(db, c.aesKey),
	} {
		if err := srv.SetOption(opt); err != nil {
			return fmt.Errorf("PrivateKeyFromDB: %v", err)
		}
	}

	log.Printf("info: SSH Server accepting connections on %s, idle-timout=%v", c.bindAddr, c.idleTimeout)
	return srv.Serve(ln)
}
