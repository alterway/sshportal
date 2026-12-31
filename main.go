package main // import "github.com/alterway/sshportal"

import (
	"context"
	"log"
	"os"
	"path"
	"time"

	"github.com/urfave/cli/v3"
)

var (
	// GitTag will be overwritten automatically by the build system
	GitTag = "n/a"
	// GitSha will be overwritten automatically by the build system
	GitSha = "n/a"
)

func main() {
	app := &cli.Command{
		Name:    path.Base(os.Args[0]),
		Authors: []any{"Manfred Touron"},
		Version: GitTag + " (" + GitSha + ")",
	}

	app.Commands = []*cli.Command{
		{
			Name:  "server",
			Usage: "Start sshportal server",
			Action: func(c context.Context, cmd *cli.Command) error {
				if err := ensureLogDirectory(cmd.String("logs-location")); err != nil {
					return err
				}
				cfg, err := parseServerConfig(cmd)
				if err != nil {
					return err
				}
				return server(cfg)
			},
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "bind-address",
					Aliases: []string{"b"},
					Sources: cli.EnvVars("SSHPORTAL_BIND"),
					Value:   ":2222",
					Usage:   "SSH server bind address",
				},
				&cli.StringFlag{
					Name:    "node-name",
					Sources: cli.EnvVars("SSHPORTAL_NODE_NAME"),
					Usage:   "Name of this instance, recorded in its sessions, when several instances share the database (default: the hostname)",
				},
				&cli.StringFlag{
					Name:    "db-driver",
					Sources: cli.EnvVars("SSHPORTAL_DB_DRIVER"),
					Value:   "sqlite3",
					Usage:   "GORM driver (sqlite3)",
				},
				&cli.StringFlag{
					Name:    "db-conn",
					Sources: cli.EnvVars("SSHPORTAL_DATABASE_URL"),
					Value:   "./sshportal.db?_fk=1",
					Usage:   "GORM connection string",
				},
				&cli.BoolFlag{
					Name:    "debug",
					Aliases: []string{"D"},
					Sources: cli.EnvVars("SSHPORTAL_DEBUG"),
					Usage:   "No effect, kept for compatibility",
					Hidden:  true,
				},
				&cli.StringFlag{
					Name:    "aes-key",
					Sources: cli.EnvVars("SSHPORTAL_AES_KEY"),
					Usage:   "Encrypt sensitive data in database (length: 16, 24 or 32)",
				},
				&cli.StringFlag{
					Name:    "aes-key-file",
					Sources: cli.EnvVars("SSHPORTAL_AES_KEY_FILE"),
					Usage:   "Read the --aes-key from this file (trailing newline ignored), to keep it out of the environment and the command line",
				},
				&cli.StringFlag{
					Name:    "logs-location",
					Sources: cli.EnvVars("SSHPORTAL_LOGS_LOCATION"),
					Value:   "./log",
					Usage:   "Store user session files",
				},
				&cli.DurationFlag{
					Name:  "idle-timeout",
					Value: 0,
					Usage: "Duration before an inactive connection is timed out (0 to disable)",
				},
				&cli.StringFlag{
					Name:    "acl-check-cmd",
					Sources: cli.EnvVars("SSHPORTAL_ACL_CHECK_CMD"),
					Usage:   "Execute external command to check ACL",
				},
				&cli.BoolFlag{
					Name:    "disable-invite",
					Sources: cli.EnvVars("SSHPORTAL_DISABLE_INVITE"),
					Usage:   "Disable the invitations on this instance: 'user invite', 'user update --gen_invite' and the 'invite:<token>' logins are refused; create the users with 'user create --key'",
				},
				&cli.IntFlag{
					Name:    "auth-max-failures",
					Sources: cli.EnvVars("SSHPORTAL_AUTH_MAX_FAILURES"),
					Value:   20,
					Usage:   "Authentication failures (unknown keys, invalid invitations, passwords) after which an address is banned for --auth-ban-duration; a successful login resets the count. 0 disables the ban",
				},
				&cli.DurationFlag{
					Name:    "auth-ban-duration",
					Sources: cli.EnvVars("SSHPORTAL_AUTH_BAN_DURATION"),
					Value:   15 * time.Minute,
					Usage:   "How long an address is banned, and the period over which its failures are counted",
				},
				&cli.DurationFlag{
					Name:    "access-check-interval",
					Sources: cli.EnvVars("SSHPORTAL_ACCESS_CHECK_INTERVAL"),
					Value:   time.Minute,
					Usage:   "How often the access of the open sessions to the hosts is checked again (user or key removed, ACLs no longer allowing the host): a session no longer allowed is closed. Runs --acl-check-cmd at each check. 0 disables the checks",
				},
				&cli.DurationFlag{
					Name:    "session-retention-duration",
					Sources: cli.EnvVars("SSHPORTAL_SESSION_RETENTION_DURATION"),
					Value:   10 * 24 * time.Hour,
					Usage:   "How long to keep closed sessions logs in DB before deleting them (Go duration string)",
				},
				&cli.DurationFlag{
					Name:    "session-cleanup-interval",
					Sources: cli.EnvVars("SSHPORTAL_SESSION_CLEANUP_INTERVAL"),
					Value:   12 * time.Hour,
					Usage:   "How often to run the closed sessions cleanup job (Go duration string).Set 0 to disable cleanup",
				},
				&cli.IntFlag{
					Name:    "session-cleanup-batch-size",
					Sources: cli.EnvVars("SSHPORTAL_SESSION_CLEANUP_BATCH_SIZE"),
					Value:   5000,
					Usage:   "Number of closed sessions deleted per transaction by the cleanup job (at most 10000 advised). Set 0 to delete them in a single transaction",
				},
				&cli.DurationFlag{
					Name:    "session-cleanup-batch-pause",
					Sources: cli.EnvVars("SSHPORTAL_SESSION_CLEANUP_BATCH_PAUSE"),
					Value:   200 * time.Millisecond,
					Usage:   "Pause between two batches of the closed sessions cleanup job (Go duration string), to spare the database and its replication",
				},
			},
		},
		{
			Name: "healthcheck",
			Action: func(c context.Context, cmd *cli.Command) error {
				cfg, err := parseServerConfig(cmd)
				if err != nil {
					return err
				}
				return healthcheck(cfg, cmd.String("addr"), cmd.Bool("wait"), cmd.Bool("quiet"))
			},
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "addr",
					Aliases: []string{"a"},
					Value:   "localhost:2222",
					Usage:   "sshportal server address",
				},
				&cli.StringFlag{
					Name:    "db-driver",
					Sources: cli.EnvVars("SSHPORTAL_DB_DRIVER"),
					Value:   "sqlite3",
					Usage:   "GORM driver (sqlite3)",
				},
				&cli.StringFlag{
					Name:    "db-conn",
					Sources: cli.EnvVars("SSHPORTAL_DATABASE_URL"),
					Value:   "./sshportal.db?_fk=1",
					Usage:   "GORM connection string",
				},
				&cli.BoolFlag{
					Name:    "wait",
					Aliases: []string{"w"},
					Usage:   "Loop indefinitely until sshportal is ready",
				},
				&cli.BoolFlag{
					Name:    "quiet",
					Aliases: []string{"q"},
					Usage:   "Do not print errors, if any",
				},
			},
		},
		{
			Name:   "_test_server",
			Hidden: true,
			Action: testServer,
		},
	}

	if err := app.Run(context.Background(), os.Args); err != nil {
		log.Fatalf("error: %v", err)
	}
}
