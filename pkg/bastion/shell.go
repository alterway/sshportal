package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/alterway/sshportal/pkg/crypto"
	"github.com/alterway/sshportal/pkg/dbmodels"
	"github.com/alterway/sshportal/pkg/utils"

	"github.com/asaskevich/govalidator/v12"
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
	gliderssh "github.com/tailscale/gliderssh"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
	"gorm.io/gorm"
)

var banner = `

    __________ _____           __       __
   / __/ __/ // / _ \___  ____/ /____ _/ /
  _\ \_\ \/ _  / ___/ _ \/ __/ __/ _ '/ /
 /___/___/_//_/_/   \___/_/  \__/\_,_/_/


`
var startTime = time.Now()

const (
	naMessage = "n/a"
	// name of the `create` subcommand of each resource
	cmdCreateName = "create"
)

const (
	Reset   = "\033[0m"
	Bold    = "\033[1m"
	FgGreen = "\033[32m"
	FgRed   = "\033[31m"
	FgMag   = "\033[35m"
)

const (
	FlagCommentName  = "comment"
	FlagCommentUsage = "Adds a comment"
	FlagLatestName   = "latest"
	FlagQuietUsage   = "Only display IDs"
	FlagQuietName    = "quiet"
	FlagInspectName  = "inspect"
	UserAdminName    = "admin"
	FlagLimitName    = "limit"
	FlagLimitUsage   = "Limit the number of item to display (0 for no limit)"
	FlagLimitDefault = 250
)

const defaultBatchSize = 3000

func shell(s gliderssh.Session, version, gitSha, gitTag string) error {
	var (
		sshCommand = s.Command()
		actx       = s.Context().Value(authContextKey).(*authContext)
	)
	if len(sshCommand) == 0 {
		if _, err := fmt.Fprint(s, banner); err != nil {
			return err
		}
	}

	cli.OsExiter = func(c int) {}
	cli.HelpFlag = &cli.BoolFlag{
		Name:    "help",
		Aliases: []string{"h"},
		Hidden:  true,
	}

	app := &cli.Command{
		Name:        " ", // empty string is overridden with "config" by the library
		Usage:       "SSH bastion server shell",
		Writer:      s,
		HideVersion: true,
	}

	dbmodels.InitValidator()

	// the user is loaded again before each command (see refreshMyself): a
	// role removed, or the user or its key removed, apply at once to an
	// open shell. A copy, the channels of a connection sharing actx.
	me := actx.user
	var (
		myself = &me
		db     = actx.db
	)
	refreshMyself := func() error {
		user, err := loadConnUser(db, actx.user.ID, actx.userKey.ID)
		if err != nil {
			return err
		}
		*myself = user
		return nil
	}

	app.Commands = []*cli.Command{
		{
			Name:  "acl",
			Usage: "Manages ACLs",
			Commands: []*cli.Command{
				{
					Name:  cmdCreateName,
					Usage: "Creates a new ACL",
					Flags: []cli.Flag{
						&cli.StringSliceFlag{Name: "hostgroup", Aliases: []string{"hg"}, Usage: "Assigns `HOSTGROUPS` to the acl"},
						&cli.StringSliceFlag{Name: "usergroup", Aliases: []string{"ug"}, Usage: "Assigns `USERGROUP` to the acl"},
						&cli.StringFlag{Name: "pattern", Usage: "Not implemented yet (refused)", Hidden: true},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
						&cli.StringFlag{Name: "action", Usage: "Assigns the ACL action (allow,deny)", Value: string(dbmodels.ACLActionAllow)},
						&cli.UintFlag{Name: "weight", Aliases: []string{"w"}, Usage: "Assigns the ACL weight (priority)"},
						&cli.StringFlag{Name: "inception", Aliases: []string{"i"}, Usage: "Assigns inception date-time"},
						&cli.StringFlag{Name: "expiration", Aliases: []string{"e"}, Usage: "Assigns expiration date-time"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}
						if cmd.IsSet("pattern") {
							return errACLHostPattern
						}

						inception, err := parseOptionalTime(cmd.String("inception"))
						if err != nil {
							return err
						}
						expiration, err := parseOptionalTime(cmd.String("expiration"))
						if err != nil {
							return err
						}

						acl := dbmodels.ACL{
							Comment:    cmd.String(FlagCommentName),
							UserGroups: []*dbmodels.UserGroup{},
							HostGroups: []*dbmodels.HostGroup{},
							Weight:     cmd.Uint("weight"),
							Inception:  inception,
							Expiration: expiration,
							Action:     cmd.String("action"),
						}
						if acl.Action != string(dbmodels.ACLActionAllow) && acl.Action != string(dbmodels.ACLActionDeny) {
							return fmt.Errorf("invalid action %q, allowed values: allow, deny", acl.Action)
						}
						if _, err := govalidator.ValidateStruct(acl); err != nil {
							return err
						}

						var userGroups []*dbmodels.UserGroup
						if err := dbmodels.UserGroupsPreload(dbmodels.UserGroupsByIdentifiers(db, cmd.StringSlice("usergroup"))).Find(&userGroups).Error; err != nil {
							return err
						}
						acl.UserGroups = append(acl.UserGroups, userGroups...)
						var hostGroups []*dbmodels.HostGroup
						if err := dbmodels.HostGroupsPreload(dbmodels.HostGroupsByIdentifiers(db, cmd.StringSlice("hostgroup"))).Find(&hostGroups).Error; err != nil {
							return err
						}
						acl.HostGroups = append(acl.HostGroups, hostGroups...)

						if len(acl.UserGroups) == 0 {
							return fmt.Errorf("an ACL must have at least one user group")
						}
						if len(acl.HostGroups) == 0 {
							return fmt.Errorf("an ACL must have at least one host group")
						}

						if err := db.Create(&acl).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "%d\n", acl.ID)
						return nil
					},
				}, {
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more ACLs",
					ArgsUsage: "ACL...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var acls []dbmodels.ACL
						if err := dbmodels.ACLsPreload(dbmodels.ACLsByIdentifiers(db, cmd.Args().Slice())).Find(&acls).Error; err != nil {
							return err
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(acls)
					},
				}, {
					Name:  "ls",
					Usage: "Lists ACLs",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest ACL"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc").Preload("UserGroups").Preload("HostGroups")

						var total int64
						if err := db.Model(&dbmodels.ACL{}).Count(&total).Error; err != nil {
							return err
						}

						var acls []dbmodels.ACL
						var err error

						if cmd.Bool(FlagLatestName) {
							var acl dbmodels.ACL
							if err := query.First(&acl).Error; err != nil {
								return err
							}
							acls = append(acls, acl)
						} else {
							acls, err = FetchPaginated[dbmodels.ACL](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.ACL) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, acl := range acls {
								fmt.Fprintln(s, acl.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header(
							"ID",
							"Weight",
							"User groups",
							"Host groups",
							"Host pattern",
							"Action",
							"Inception",
							"Expiration",
							"Updated",
							"Created",
							"Comment",
						)
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s ACLs", FormatCount(len(acls), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, acl := range acls {
							userGroups := []string{}
							hostGroups := []string{}
							for _, entity := range acl.UserGroups {
								userGroups = append(userGroups, entity.Name)
							}
							for _, entity := range acl.HostGroups {
								hostGroups = append(hostGroups, entity.Name)
							}

							inception := ""
							if acl.Inception != nil {
								inception = acl.Inception.Format("2006-01-02 15:04 MST")
							}
							expiration := ""
							if acl.Expiration != nil {
								expiration = acl.Expiration.Format("2006-01-02 15:04 MST")
							}

							if err := table.Append(
								fmt.Sprintf("%d", acl.ID),
								fmt.Sprintf("%d", acl.Weight),
								strings.Join(userGroups, ", "),
								strings.Join(hostGroups, ", "),
								acl.HostPattern,
								acl.Action,
								inception,
								expiration,
								utils.Time(acl.UpdatedAt),
								utils.Time(acl.CreatedAt),
								acl.Comment,
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more ACLs",
					ArgsUsage: "ACL...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						return dbmodels.ACLsByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.ACL{}).Error
					},
				}, {
					Name:      "update",
					Usage:     "Updates an existing acl",
					ArgsUsage: "ACL...",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "action", Aliases: []string{"a"}, Usage: "Update action"},
						&cli.StringFlag{Name: "pattern", Aliases: []string{"p"}, Usage: "Not implemented yet (refused)", Hidden: true},
						&cli.BoolFlag{Name: "unset-pattern", Usage: "Remove the host pattern (host patterns are not implemented yet)"},
						&cli.UintFlag{Name: "weight", Aliases: []string{"w"}, Usage: "Update weight"},
						&cli.StringFlag{Name: "inception", Aliases: []string{"i"}, Usage: "Update inception date-time"},
						&cli.BoolFlag{Name: "unset-inception", Usage: "Unset inception date-time"},
						&cli.BoolFlag{Name: "unset-expiration", Usage: "Unset expiration date-time"},
						&cli.StringFlag{Name: "expiration", Aliases: []string{"e"}, Usage: "Update expiration date-time"},
						&cli.StringFlag{Name: FlagCommentName, Aliases: []string{"c"}, Usage: "Update comment"},
						&cli.StringSliceFlag{Name: "assign-usergroup", Aliases: []string{"ug"}, Usage: "Assign the ACL to new `USERGROUPS`"},
						&cli.StringSliceFlag{Name: "unassign-usergroup", Aliases: []string{"uug"}, Usage: "Unassign the ACL from `USERGROUPS`"},
						&cli.StringSliceFlag{Name: "assign-hostgroup", Aliases: []string{"hg"}, Usage: "Assign the ACL to new `HOSTGROUPS`"},
						&cli.StringSliceFlag{Name: "unassign-hostgroup", Aliases: []string{"uhg"}, Usage: "Unassign the ACL from `HOSTGROUPS`"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}
						if cmd.IsSet("pattern") {
							return errACLHostPattern
						}

						var acls []*dbmodels.ACL
						if err := dbmodels.ACLsByIdentifiers(db, cmd.Args().Slice()).Find(&acls).Error; err != nil {
							return err
						}

						tx := db.Begin()
						for _, acl := range acls {
							model := tx.Model(acl)
							inception, err := parseOptionalTime(cmd.String("inception"))
							if err != nil {
								return err
							}
							expiration, err := parseOptionalTime(cmd.String("expiration"))
							if err != nil {
								return err
							}

							update := dbmodels.ACL{
								Action:     cmd.String("action"),
								Weight:     cmd.Uint("weight"),
								Inception:  inception,
								Expiration: expiration,
								Comment:    cmd.String(FlagCommentName),
							}
							if err := model.Updates(update).Error; err != nil {
								tx.Rollback()
								return err
							}

							if cmd.Bool("unset-pattern") {
								if err := model.Update("host_pattern", "").Error; err != nil {
									tx.Rollback()
									return err
								}
							}

							if cmd.Bool("unset-inception") {
								if err := model.Update("inception", nil).Error; err != nil {
									tx.Rollback()
									return err
								}
							}
							if cmd.Bool("unset-expiration") {
								if err := model.Update("expiration", nil).Error; err != nil {
									tx.Rollback()
									return err
								}
							}

							// associations
							var appendUserGroups []dbmodels.UserGroup
							var deleteUserGroups []dbmodels.UserGroup
							if err := dbmodels.UserGroupsByIdentifiers(db, cmd.StringSlice("assign-usergroup")).Find(&appendUserGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							if err := dbmodels.UserGroupsByIdentifiers(db, cmd.StringSlice("unassign-usergroup")).Find(&deleteUserGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							if err := model.Association("UserGroups").Append(&appendUserGroups); err != nil {
								tx.Rollback()
								return err
							}
							if len(deleteUserGroups) > 0 {
								if err := model.Association("UserGroups").Delete(deleteUserGroups); err != nil {
									tx.Rollback()
									return err
								}
							}

							var appendHostGroups []dbmodels.HostGroup
							var deleteHostGroups []dbmodels.HostGroup
							if err := dbmodels.HostGroupsByIdentifiers(db, cmd.StringSlice("assign-hostgroup")).Find(&appendHostGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							if err := dbmodels.HostGroupsByIdentifiers(db, cmd.StringSlice("unassign-hostgroup")).Find(&deleteHostGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							if err := model.Association("HostGroups").Append(&appendHostGroups); err != nil {
								tx.Rollback()
								return err
							}
							if len(deleteHostGroups) > 0 {
								if err := model.Association("HostGroups").Delete(deleteHostGroups); err != nil {
									tx.Rollback()
									return err
								}
							}
						}

						return tx.Commit().Error
					},
				},
			},
		}, {
			Name:  "config",
			Usage: "Manages global configuration",
			Commands: []*cli.Command{
				{
					Name:        "backup",
					Usage:       "Export a backup to stdout",
					Description: "ssh admin@portal config backup > sshportal.bkp",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: "indent", Usage: "uses indented JSON"},
						&cli.BoolFlag{Name: "decrypt", Usage: "decrypt sensitive data"},
						&cli.BoolFlag{Name: "ignore-events", Usage: "do not backup events data"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						config := dbmodels.Config{}
						if err := dbmodels.HostsPreload(db).Find(&config.Hosts).Error; err != nil {
							return err
						}

						if err := dbmodels.SSHKeysPreload(db).Find(&config.SSHKeys).Error; err != nil {
							return err
						}

						if !cmd.Bool("decrypt") {
							for _, key := range config.SSHKeys {
								if err := crypto.EncryptField(actx.aesKey, &key.PrivKey); err != nil {
									return err
								}
							}
						}

						if err := dbmodels.HostsPreload(db).Find(&config.Hosts).Error; err != nil {
							return err
						}

						if err := dbmodels.UserKeysPreload(db).Find(&config.UserKeys).Error; err != nil {
							return err
						}
						if err := dbmodels.UsersPreload(db).Find(&config.Users).Error; err != nil {
							return err
						}
						if err := dbmodels.UserGroupsPreload(db).Find(&config.UserGroups).Error; err != nil {
							return err
						}
						if err := dbmodels.HostGroupsPreload(db).Find(&config.HostGroups).Error; err != nil {
							return err
						}
						if err := dbmodels.ACLsPreload(db).Find(&config.ACLs).Error; err != nil {
							return err
						}
						if err := db.Find(&config.Settings).Error; err != nil {
							return err
						}
						if err := dbmodels.SessionsPreload(db).Find(&config.Sessions).Error; err != nil {
							return err
						}
						if !cmd.Bool("ignore-events") {
							if err := dbmodels.EventsPreload(db).Find(&config.Events).Error; err != nil {
								return err
							}
						}
						config.Date = time.Now()
						enc := json.NewEncoder(s)
						if cmd.Bool("indent") {
							enc.SetIndent("", "  ")
						}
						return enc.Encode(config)
					},
				}, {
					Name:  "restore",
					Usage: "Restores a backup from stdin",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: "confirm", Usage: "yes, I want to replace everything with this backup!"},
						&cli.BoolFlag{Name: "decrypt", Usage: "do not encrypt sensitive data"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						config := dbmodels.Config{}

						dec := json.NewDecoder(s)
						if err := dec.Decode(&config); err != nil {
							return err
						}

						fmt.Fprintf(s, "Loaded backup file (date=%v)\n", config.Date)
						fmt.Fprintf(s, "* %d ACLs\n", len(config.ACLs))
						fmt.Fprintf(s, "* %d HostGroups\n", len(config.HostGroups))
						fmt.Fprintf(s, "* %d Hosts\n", len(config.Hosts))
						fmt.Fprintf(s, "* %d Keys\n", len(config.SSHKeys))
						fmt.Fprintf(s, "* %d UserGroups\n", len(config.UserGroups))
						fmt.Fprintf(s, "* %d Userkeys\n", len(config.UserKeys))
						fmt.Fprintf(s, "* %d Users\n", len(config.Users))
						fmt.Fprintf(s, "* %d Settings\n", len(config.Settings))
						fmt.Fprintf(s, "* %d Sessions\n", len(config.Sessions))
						fmt.Fprintf(s, "* %d Events\n", len(config.Events))

						if !cmd.Bool("confirm") {
							fmt.Fprintf(s, "restore will erase and replace everything in the database.\nIf you are ok, add the '--confirm' to the restore command\n")
							return fmt.Errorf("")
						}

						tx := db.Begin()

						// FIXME: handle different migrations:
						//   1. drop tables
						//   2. apply migrations `1` to `<backup-migration-id>`
						//   3. restore data
						//   4. continues migrations

						// FIXME: tell the administrator to restart the server
						// if the master host key changed

						tableNames := []string{
							"acls",
							"events",
							"host_group_acls",
							"host_groups",
							"host_host_groups",
							"hosts",
							"sessions",
							"settings",
							"ssh_keys",
							"user_group_acls",
							"user_groups",
							"user_keys",
							"user_roles",
							"user_user_groups",
							"user_user_roles",
							"users",
							// "migrations",
						}
						for _, tableName := range tableNames {
							/* #nosec */
							if err := tx.Exec(fmt.Sprintf("DELETE FROM %s", tableName)).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, host := range config.Hosts {
							host := host
							// passwords are not supported anymore: dropped
							// from the backups made before
							if host.RemovePassword() {
								fmt.Fprintf(s, "warning: host %q: password removed (not supported anymore), set a key with 'host update --key'\n", host.Name)
							}
							if err := tx.FirstOrCreate(&host).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, user := range config.Users {
							user := user
							// the tokens of the backups made before migration
							// 38 are in clear
							user.InviteToken = storedInviteToken(user.InviteToken)
							if err := tx.FirstOrCreate(&user).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, acl := range config.ACLs {
							acl := acl
							if err := tx.FirstOrCreate(&acl).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, hostGroup := range config.HostGroups {
							hostGroup := hostGroup
							if err := tx.FirstOrCreate(&hostGroup).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, userGroup := range config.UserGroups {
							userGroup := userGroup
							if err := tx.FirstOrCreate(&userGroup).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, sshKey := range config.SSHKeys {
							sshKey := sshKey
							if !cmd.Bool("decrypt") {
								if err := crypto.EncryptField(actx.aesKey, &sshKey.PrivKey); err != nil {
									return err
								}
							}
							if err := tx.FirstOrCreate(&sshKey).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, userKey := range config.UserKeys {
							userKey := userKey
							if err := tx.FirstOrCreate(&userKey).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, setting := range config.Settings {
							setting := setting
							if err := tx.FirstOrCreate(&setting).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, session := range config.Sessions {
							session := session
							if err := tx.FirstOrCreate(&session).Error; err != nil {
								tx.Rollback()
								return err
							}
						}
						for _, event := range config.Events {
							event := event
							if err := tx.FirstOrCreate(&event).Error; err != nil {
								tx.Rollback()
								return err
							}
						}

						if err := tx.Commit().Error; err != nil {
							return err
						}

						fmt.Fprintf(s, "Import done.\n")
						return nil
					},
				},
			},
		}, {
			Name:  "event",
			Usage: "Manages events",
			Commands: []*cli.Command{
				{
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more events",
					ArgsUsage: "EVENT...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var events []*dbmodels.Event
						if err := dbmodels.EventsPreload(dbmodels.EventsByIdentifiers(db, cmd.Args().Slice())).Find(&events).Error; err != nil {
							return err
						}

						for _, event := range events {
							if len(event.Args) > 0 {
								if err := json.Unmarshal(event.Args, &event.ArgsMap); err != nil {
									return err
								}
							}
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(events)
					},
				}, {
					Name:  "ls",
					Usage: "Lists events",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest event"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc").Preload("Author")

						var total int64
						if err := db.Model(&dbmodels.Event{}).Count(&total).Error; err != nil {
							return err
						}

						var events []dbmodels.Event
						var err error

						if cmd.Bool(FlagLatestName) {
							var event dbmodels.Event
							if err := query.First(&event).Error; err != nil {
								return err
							}
							events = append(events, event)
						} else {
							events, err = FetchPaginated[dbmodels.Event](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.Event) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, event := range events {
								fmt.Fprintln(s, event.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header("ID", "Author", "Domain", "Action", "Entity", "Args", "Date")
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s events", FormatCount(len(events), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, event := range events {
							author := ""
							if event.Author != nil {
								author = event.Author.Name
							}

							if err := table.Append(
								fmt.Sprintf("%d", event.ID),
								author,
								event.Domain,
								event.Action,
								event.Entity,
								wrapText(string(event.Args), 30),
								utils.Time(event.CreatedAt),
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				},
			},
		}, {
			Name:  "host",
			Usage: "Manages hosts",
			Commands: []*cli.Command{
				{
					Name:      cmdCreateName,
					ArgsUsage: "[ssh://]<user>@<host>[:<port>]",
					Usage:     "Creates a new host",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Assigns a name to the host"},
						&cli.StringFlag{Name: FlagCommentName, Aliases: []string{"c"}},
						&cli.StringFlag{Name: "key", Aliases: []string{"k"}, Usage: "`KEY` to use for authentication (default: \"default\")"},
						&cli.StringFlag{Name: "hop", Aliases: []string{"o"}, Usage: "Hop to use for connecting to the server"},
						&cli.StringFlag{Name: "logging", Aliases: []string{"l"}, Usage: "Logging mode (disabled, input, everything)"},
						&cli.StringSliceFlag{Name: "group", Aliases: []string{"g"}, Usage: "Assigns the host to `HOSTGROUPS` (default: \"default\")"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() != 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						u, err := parseInputURL(cmd.Args().First())
						if err != nil {
							return err
						}
						host := &dbmodels.Host{
							URL:     u.String(),
							Comment: cmd.String(FlagCommentName),
						}
						matched, err := regexp.MatchString(`^([0-9]{1,3}.){3}.([0-9]{1,3})$`, host.Hostname())
						if err != nil {
							return err
						}
						if matched {
							host.Name = host.Hostname()
						} else {
							host.Name = strings.Split(host.Hostname(), ".")[0]
						}

						if cmd.String("hop") != "" {
							hop, err := dbmodels.HostByName(db, cmd.String("hop"))
							if err != nil {
								return err
							}
							host.Hop = hop
						}
						if cmd.String("name") != "" {
							host.Name = cmd.String("name")
						}

						host.Logging = "everything" // default is everything
						if cmd.String("logging") != "" {
							host.Logging = cmd.String("logging")
						}
						if err := checkNameAvailable(db, &dbmodels.Host{}, "host", host.Name); err != nil {
							return err
						}

						if _, err := govalidator.ValidateStruct(host); err != nil {
							return err
						}

						inputKey := cmd.String("key")
						if inputKey == "" {
							inputKey = "default"
						}
						var key dbmodels.SSHKey
						if err := dbmodels.SSHKeysByIdentifiers(db, []string{inputKey}).First(&key).Error; err != nil {
							return err
						}
						host.SSHKeyID = key.ID

						// host group
						inputGroups := cmd.StringSlice("group")
						if len(inputGroups) == 0 {
							inputGroups = []string{"default"}
						}
						if err := dbmodels.HostGroupsByIdentifiers(db, inputGroups).Find(&host.Groups).Error; err != nil {
							return err
						}

						if err := db.Create(&host).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "%d\n", host.ID)
						return nil
					},
				}, {
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more hosts",
					ArgsUsage: "HOST...",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: "decrypt", Usage: "No effect (host passwords are not supported anymore), kept for compatibility", Hidden: true},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{"admin", "listhosts"}); err != nil {
							return err
						}

						var hosts []*dbmodels.Host
						if myself.HasRole("admin") {
							if err := dbmodels.HostsByIdentifiers(db.Preload("Groups").Preload("SSHKey"), cmd.Args().Slice()).Find(&hosts).Error; err != nil {
								return err
							}
						} else {
							if err := dbmodels.HostsByIdentifiers(db.Preload("Groups"), cmd.Args().Slice()).Find(&hosts).Error; err != nil {
								return err
							}
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(hosts)
					},
				}, {
					Name:  "ls",
					Usage: "Lists hosts",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest host"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{"admin", "listhosts"}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc").Preload("Groups")

						var total int64
						if err := db.Model(&dbmodels.Host{}).Count(&total).Error; err != nil {
							return err
						}

						var hosts []dbmodels.Host
						var err error

						if cmd.Bool(FlagLatestName) {
							var host dbmodels.Host
							if err := query.First(&host).Error; err != nil {
								return err
							}
							hosts = append(hosts, host)
						} else {
							hosts, err = FetchPaginated[dbmodels.Host](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.Host) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, host := range hosts {
								fmt.Fprintln(s, host.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header(
							"ID",
							"Name",
							"URL",
							"Key",
							"Groups",
							"Updated",
							"Created",
							"Comment",
							"Hop",
							"Logging",
						)
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s hosts", FormatCount(len(hosts), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, host := range hosts {
							authKey := ""
							if host.SSHKeyID > 0 {
								var key dbmodels.SSHKey
								if err := db.Model(&host).Association("SSHKey").Find(&key); err != nil {
									return err
								}
								authKey = key.Name
							}
							groupNames := []string{}
							for _, hostGroup := range host.Groups {
								groupNames = append(groupNames, hostGroup.Name)
							}
							var hop string
							if host.HopID != 0 {
								var hopHost dbmodels.Host
								if err := db.Model(&host).Association("Hop").Find(&hopHost); err != nil {
									return err
								}
								hop = hopHost.Name
								if hop == "" {
									// connections to this host are refused
									hop = fmt.Sprintf("#%d (not found)", host.HopID)
								}
							} else {
								hop = ""
							}
							if err := table.Append(
								fmt.Sprintf("%d", host.ID),
								host.Name,
								host.String(),
								authKey,
								strings.Join(groupNames, ", "),
								utils.Time(host.UpdatedAt),
								utils.Time(host.CreatedAt),
								host.Comment,
								hop,
								host.Logging,
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more hosts",
					ArgsUsage: "HOST...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						return dbmodels.HostsByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.Host{}).Error
					},
				}, {
					Name:      "update",
					Usage:     "Updates an existing host",
					ArgsUsage: "HOST...",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Rename the host"},
						&cli.StringFlag{Name: "url", Aliases: []string{"u"}, Usage: "Update connection URL"},
						&cli.StringFlag{Name: FlagCommentName, Aliases: []string{"c"}, Usage: "Update/set a host comment"},
						&cli.StringFlag{Name: "key", Aliases: []string{"k"}, Usage: "Link a `KEY` to use for authentication"},
						&cli.StringFlag{Name: "hop", Aliases: []string{"o"}, Usage: "Change the hop to use for connecting to the server"},
						&cli.StringFlag{Name: "logging", Aliases: []string{"l"}, Usage: "Logging mode (disabled, input, everything)"},
						&cli.BoolFlag{Name: "reset", Aliases: []string{"r"}, Usage: "Reset host key associated with the server."},
						&cli.BoolFlag{Name: "unset-hop", Usage: "Remove the hop set for this host"},
						&cli.StringSliceFlag{Name: "assign-group", Aliases: []string{"g"}, Usage: "Assign the host to a new `HOSTGROUPS`"},
						&cli.StringSliceFlag{Name: "unassign-group", Aliases: []string{"ug"}, Usage: "Unassign the host from a `HOSTGROUPS`"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var hosts []dbmodels.Host
						if err := dbmodels.HostsByIdentifiers(db, cmd.Args().Slice()).Find(&hosts).Error; err != nil {
							return err
						}

						if len(hosts) > 1 && cmd.String("name") != "" {
							return fmt.Errorf("cannot set --name when editing multiple hosts at once")
						}

						tx := db.Begin()
						for _, host := range hosts {
							host := host
							model := tx.Model(&host)
							// simple fields
							for _, fieldname := range []string{"name", FlagCommentName} {
								if cmd.String(fieldname) != "" {
									if err := model.Update(fieldname, cmd.String(fieldname)).Error; err != nil {
										tx.Rollback()
										return err
									}
								}
							}

							// Host key
							if cmd.Bool("reset") {
								if err := model.Update("HostKey", nil).Error; err != nil {
									tx.Rollback()
									return err
								}
							}

							// url
							if cmd.String("url") != "" {
								u, err := parseInputURL(cmd.String("url"))
								if err != nil {
									tx.Rollback()
									return err
								}
								if err := model.Update("url", u.String()).Error; err != nil {
									tx.Rollback()
									return err
								}
							}

							// hop
							if cmd.String("hop") != "" {
								hop, err := dbmodels.HostByName(db, cmd.String("hop"))
								if err != nil {
									tx.Rollback()
									return err
								}
								if err := model.Association("Hop").Replace(hop); err != nil {
									tx.Rollback()
									return err
								}
							}

							// logging
							if logging := cmd.String("logging"); logging != "" {
								if !dbmodels.IsValidHostLoggingMode(logging) {
									return fmt.Errorf("invalid host logging mode: %q", logging)
								}
								if err := model.Update("logging", logging).Error; err != nil {
									tx.Rollback()
									return err
								}
							}

							// remove the hop
							if cmd.Bool("unset-hop") {
								var hopHost dbmodels.Host

								if err := db.Model(&host).Association("Hop").Find(&hopHost); err != nil {
									return err
								}
								if err := model.Association("Hop").Clear(); err != nil {
									tx.Rollback()
									return err
								}
							}

							// associations
							if cmd.String("key") != "" {
								var key dbmodels.SSHKey
								if err := dbmodels.SSHKeysByIdentifiers(db, []string{cmd.String("key")}).First(&key).Error; err != nil {
									tx.Rollback()
									return err
								}
								if err := model.Association("SSHKey").Replace(&key); err != nil {
									tx.Rollback()
									return err
								}
							}
							var appendGroups []dbmodels.HostGroup
							var deleteGroups []dbmodels.HostGroup
							if err := dbmodels.HostGroupsByIdentifiers(db, cmd.StringSlice("assign-group")).Find(&appendGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							if err := dbmodels.HostGroupsByIdentifiers(db, cmd.StringSlice("unassign-group")).Find(&deleteGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							if err := model.Association("Groups").Append(&appendGroups); err != nil {
								tx.Rollback()
								return err
							}
							if len(deleteGroups) > 0 {
								if err := model.Association("Groups").Delete(deleteGroups); err != nil {
									tx.Rollback()
									return err
								}
							}
						}

						return tx.Commit().Error
					},
				},
			},
		}, {
			Name:  "hostgroup",
			Usage: "Manages host groups",
			Commands: []*cli.Command{
				{
					Name:  cmdCreateName,
					Usage: "Creates a new host group",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a name to the host group"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						hostGroup := dbmodels.HostGroup{
							Name:    cmd.String("name"),
							Comment: cmd.String(FlagCommentName),
						}
						if hostGroup.Name == "" {
							hostGroup.Name = utils.GetRandomName(0)
						}
						if _, err := govalidator.ValidateStruct(hostGroup); err != nil {
							return err
						}
						if err := checkNameAvailable(db, &dbmodels.HostGroup{}, "host group", hostGroup.Name); err != nil {
							return err
						}

						if err := db.Create(&hostGroup).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "%d\n", hostGroup.ID)
						return nil
					},
				}, {
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more host groups",
					ArgsUsage: "HOSTGROUP...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var hostGroups []dbmodels.HostGroup
						if err := dbmodels.HostGroupsPreload(dbmodels.HostGroupsByIdentifiers(db, cmd.Args().Slice())).Find(&hostGroups).Error; err != nil {
							return err
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(hostGroups)
					},
				}, {
					Name:  "ls",
					Usage: "Lists host groups",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest host group"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}
						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc")

						var total int64
						if err := db.Model(&dbmodels.HostGroup{}).Count(&total).Error; err != nil {
							return err
						}

						var hostGroups []dbmodels.HostGroup
						var err error

						if cmd.Bool(FlagLatestName) {
							var hostGroup dbmodels.HostGroup
							if err := query.First(&hostGroup).Error; err != nil {
								return err
							}
							hostGroups = append(hostGroups, hostGroup)
						} else {
							hostGroups, err = FetchPaginated[dbmodels.HostGroup](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.HostGroup) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, hostGroup := range hostGroups {
								fmt.Fprintln(s, hostGroup.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header("ID", "Name", "Hosts", "ACLs", "Updated", "Created", FlagCommentName)
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s host groups", FormatCount(len(hostGroups), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, hostGroup := range hostGroups {
							hostsCount := db.Model(hostGroup).Association("Hosts").Count()
							aclsCount := db.Model(hostGroup).Association("ACLs").Count()
							if err := table.Append(
								fmt.Sprintf("%d", hostGroup.ID),
								hostGroup.Name,
								fmt.Sprintf("%d", hostsCount),
								fmt.Sprintf("%d", aclsCount),
								utils.Time(hostGroup.UpdatedAt),
								utils.Time(hostGroup.CreatedAt),
								hostGroup.Comment,
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more host groups",
					ArgsUsage: "HOSTGROUP...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						return dbmodels.HostGroupsByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.HostGroup{}).Error
					},
				}, {
					Name:      "update",
					Usage:     "Updates a host group",
					ArgsUsage: "HOSTGROUP...",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a new name to the host group"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var hostgroups []*dbmodels.HostGroup
						if err := dbmodels.HostGroupsByIdentifiers(db, cmd.Args().Slice()).Find(&hostgroups).Error; err != nil {
							return err
						}

						if len(hostgroups) > 1 && cmd.String("name") != "" {
							return fmt.Errorf("cannot set --name when editing multiple hostgroups at once")
						}

						tx := db.Begin()
						for _, hostgroup := range hostgroups {
							model := tx.Model(hostgroup)
							// simple fields
							for _, fieldname := range []string{"name", FlagCommentName} {
								if cmd.String(fieldname) != "" {
									if err := model.Update(fieldname, cmd.String(fieldname)).Error; err != nil {
										tx.Rollback()
										return err
									}
								}
							}
						}
						return tx.Commit().Error
					},
				},
			},
		}, {
			Name:  "info",
			Usage: "Shows system-wide information",
			Action: func(c context.Context, cmd *cli.Command) error {
				if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
					return err
				}

				hostname, _ := os.Hostname()
				fmt.Fprintf(s, "Hostname: %s\n", hostname)
				fmt.Fprintf(s, "Node name: %s\n", actx.nodeName)
				dbMigration, err := databaseMigrationID(db)
				if err != nil {
					dbMigration = fmt.Sprintf("error: %v", err)
				}
				fmt.Fprintf(s, "DB migration (node/database): %s/%s\n", LastMigrationID, dbMigration)
				if versions, err := runningNodeVersions(db, time.Now()); err != nil {
					fmt.Fprintf(s, "Running nodes: error: %v\n", err)
				} else {
					fmt.Fprintf(s, "Running nodes: %d\n", countNodes(versions))
					if warning := nodeVersionsWarning(versions); warning != "" {
						fmt.Fprintf(s, "%sWarning: %s%s\n", FgRed, warning, Reset)
					}
				}
				fmt.Fprintf(s, "CPUs: %d\n", runtime.NumCPU())
				fmt.Fprintf(s, "DB Driver: %s\n", actx.dbDriver)
				fmt.Fprintf(s, "DB Conn: %s\n", actx.dbURL)
				fmt.Fprintf(s, "Bind Address: %s\n", actx.bindAddr)
				if actx.inviteDisabled {
					fmt.Fprintf(s, "Invitations: disabled\n")
				} else {
					fmt.Fprintf(s, "Invitations: enabled\n")
				}
				fmt.Fprintf(s, "System Time: %v\n", time.Now().Format(time.RFC3339Nano))
				fmt.Fprintf(s, "OS Type: %s\n", runtime.GOOS)
				fmt.Fprintf(s, "OS Architecture: %s\n", runtime.GOARCH)
				fmt.Fprintf(s, "Go routines: %d\n", runtime.NumGoroutine())
				fmt.Fprintf(s, "Go version (build): %v\n", runtime.Version())
				fmt.Fprintf(s, "Uptime: %v\n", time.Since(startTime))

				fmt.Fprintf(s, "User ID: %v\n", myself.ID)
				fmt.Fprintf(s, "User email: %s\n", myself.Email)
				fmt.Fprintf(s, "Version: %s\n", version)
				fmt.Fprintf(s, "GIT SHA: %s\n", gitSha)
				fmt.Fprintf(s, "GIT Tag: %s\n", gitTag)

				return nil
			},
		}, {
			Name:  "key",
			Usage: "Manages keys",
			Commands: []*cli.Command{
				{
					Name:  cmdCreateName,
					Usage: "Creates a new key",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a name to the key"},
						&cli.StringFlag{Name: "type", Value: "ed25519"},
						&cli.UintFlag{Name: "length", Value: 0},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						name := utils.GetRandomName(0)
						if cmd.String("name") != "" {
							name = cmd.String("name")
						}

						length := cmd.Uint("length")
						if length == 0 {
							switch cmd.String("type") {
							case "rsa":
								// same default as ssh-keygen
								length = 3072
							case "ed25519":
								// irrelevant for ed25519
								// set it to 1 to enforce consistency
								// and because 0 is invalid
								length = 1
							}
						}

						key, err := crypto.NewSSHKey(cmd.String("type"), length)
						if err != nil {
							return err
						}

						if actx.aesKey != "" {
							if err := crypto.EncryptField(actx.aesKey, &key.PrivKey); err != nil {
								return err
							}
						}

						key.Name = name
						key.Comment = cmd.String(FlagCommentName)

						if _, err := govalidator.ValidateStruct(key); err != nil {
							return err
						}
						if err := checkNameAvailable(db, &dbmodels.SSHKey{}, "key", key.Name); err != nil {
							return err
						}

						// save the key in database
						if err := db.Create(&key).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "%d\n", key.ID)
						return nil
					},
				}, {
					Name:  "import",
					Usage: "Imports an existing private key",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a name to the key"},
						&cli.StringFlag{Name: "type", Value: "ed25519", Usage: "Key type (rsa, ed25519)"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var name string
						if cmd.String("name") != "" {
							name = cmd.String("name")
						} else {
							name = utils.GetRandomName(0)
						}

						var value string
						xterm := term.NewTerminal(s, "Paste your key and end with a blank line> ")
						for {
							line, err := xterm.ReadLine()
							if err != nil {
								return err
							}
							if line != "" {
								value += line + "\n"
							} else {
								break
							}
						}

						var key *dbmodels.SSHKey
						var err error

						switch cmd.String("type") {
						case "rsa":
							key, err = crypto.ImportRSASSHKey(value)
						case "ed25519":
							key, err = crypto.ImportEd25519SSHKey(value)
						default:
							return fmt.Errorf("unsupported key type: %s (supported: rsa, ed25519)", cmd.String("type"))
						}

						if err != nil {
							return err
						}

						key.Name = name
						key.Comment = cmd.String(FlagCommentName)

						if _, err := govalidator.ValidateStruct(key); err != nil {
							return err
						}
						if err := checkNameAvailable(db, &dbmodels.SSHKey{}, "key", key.Name); err != nil {
							return err
						}

						// save the key in database
						if err := db.Create(&key).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "%d\n", key.ID)

						return nil
					},
				}, {
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more keys",
					ArgsUsage: "KEY...",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: "decrypt", Usage: "Decrypt sensitive data"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var keys []*dbmodels.SSHKey
						if err := dbmodels.SSHKeysByIdentifiers(dbmodels.SSHKeysPreload(db), cmd.Args().Slice()).Find(&keys).Error; err != nil {
							return err
						}

						if cmd.Bool("decrypt") {
							for _, key := range keys {
								if err := crypto.DecryptField(actx.aesKey, &key.PrivKey); err != nil {
									return fmt.Errorf("failed to decrypt PrivKey '%s' | %v", key.Name, err)
								}
							}
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(keys)
					},
				}, {
					Name:  "ls",
					Usage: "Lists keys",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest key"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc").Preload("Hosts")

						var total int64
						if err := db.Model(&dbmodels.SSHKey{}).Count(&total).Error; err != nil {
							return err
						}

						var sshKeys []dbmodels.SSHKey
						var err error

						if cmd.Bool(FlagLatestName) {
							var sshKey dbmodels.SSHKey
							if err := query.First(&sshKey).Error; err != nil {
								return err
							}
							sshKeys = append(sshKeys, sshKey)
						} else {
							sshKeys, err = FetchPaginated[dbmodels.SSHKey](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.SSHKey) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, sshKey := range sshKeys {
								fmt.Fprintln(s, sshKey.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header(
							"ID",
							"Name",
							"Type",
							"Length",
							"Hosts",
							"Updated",
							"Created",
							"Comment",
						)
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s keys", FormatCount(len(sshKeys), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, key := range sshKeys {
							if err := table.Append(
								fmt.Sprintf("%d", key.ID),
								key.Name,
								key.Type,
								fmt.Sprintf("%d", key.Length),
								fmt.Sprintf("%d", len(key.Hosts)),
								utils.Time(key.UpdatedAt),
								utils.Time(key.CreatedAt),
								key.Comment,
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more keys",
					ArgsUsage: "KEY...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						return dbmodels.SSHKeysByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.SSHKey{}).Error
					},
				}, {
					Name:      "setup",
					Usage:     "Return shell command to install key on remote host",
					ArgsUsage: "KEY",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() != 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						// not checking roles, everyone with an account can see how to enroll new hosts

						var key dbmodels.SSHKey
						if err := dbmodels.SSHKeysByIdentifiers(db, cmd.Args().Slice()).First(&key).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "umask 077; mkdir -p .ssh; echo %s sshportal >> .ssh/authorized_keys\n", key.PubKey)
						return nil
					},
				}, {
					Name:      "show",
					Usage:     "Shows standard information on a `KEY`",
					ArgsUsage: "KEY",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() != 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var key dbmodels.SSHKey
						if err := dbmodels.SSHKeysByIdentifiers(dbmodels.SSHKeysPreload(db), cmd.Args().Slice()).First(&key).Error; err != nil {
							return err
						}

						if err := crypto.DecryptField(actx.aesKey, &key.PrivKey); err != nil {
							return fmt.Errorf("failed to decrypt PrivKey '%s' | %v", key.Name, err)
						}

						type line struct {
							key   string
							value string
						}
						type section struct {
							name  string
							lines []line
						}
						var hosts []string
						for _, host := range key.Hosts {
							hosts = append(hosts, host.Name)
						}
						sections := []section{
							{
								name: "General",
								lines: []line{
									{"Name", key.Name},
									{"Type", key.Type},
									{"Length", fmt.Sprintf("%d", key.Length)},
									{"Comment", key.Comment},
								},
							}, {
								name: "Relationships",
								lines: []line{
									{"Linked hosts", fmt.Sprintf("%s (%d)", strings.Join(hosts, ", "), len(hosts))},
								},
							}, {
								name: "Crypto",
								lines: []line{
									{"authorized_key format", key.PubKey},
								},
							}, {
								name: "Help",
								lines: []line{
									{FlagInspectName, fmt.Sprintf("ssh sshportal key inspect %s", key.Name)},
									{"setup", fmt.Sprintf(`ssh user@example.com "$(ssh sshportal key setup %s)"`, key.Name)},
								},
							},
						}

						for _, section := range sections {
							fmt.Fprintf(s, "%s\n%s\n", FgMag+section.name+Reset, strings.Repeat("=", len(section.name)))
							for _, line := range section.lines {
								if strings.Contains(line.value, "\n") {
									fmt.Fprintf(s, "%s:\n%s\n", FgRed+line.key+Reset, line.value)
								} else {
									fmt.Fprintf(s, "%s: %s\n", FgRed+line.key+Reset, line.value)
								}
							}
							fmt.Fprintf(s, "\n")
						}
						return nil
					},
				},
			},
		}, {
			Name:  "user",
			Usage: "Manages users",
			Commands: []*cli.Command{
				{
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more users",
					ArgsUsage: "USER...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var users []dbmodels.User
						if err := dbmodels.UsersPreload(dbmodels.UsersByIdentifiers(db, cmd.Args().Slice())).Find(&users).Error; err != nil {
							return err
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(users)
					},
				}, {
					Name:      cmdCreateName,
					ArgsUsage: "<email>",
					Usage:     "Creates a new user, without invitation",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a name to the user (default: the part of the email before @)"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
						&cli.StringSliceFlag{Name: "group", Aliases: []string{"g"}, Usage: "Names or IDs of `USERGROUPS` (default: \"default\")"},
						&cli.StringSliceFlag{Name: "key", Aliases: []string{"k"}, Usage: "Public `KEY` of the user, in the authorized_keys format (repeatable); without key, add one later with 'userkey create'"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() != 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						email := cmd.Args().First()
						if !utils.ValidateEmail(email) {
							return fmt.Errorf("invalid email")
						}
						name := strings.Split(email, "@")[0]
						if cmd.String("name") != "" {
							name = cmd.String("name")
						}
						user := dbmodels.User{
							Name:    name,
							Email:   email,
							Comment: cmd.String(FlagCommentName),
						}
						if _, err := govalidator.ValidateStruct(user); err != nil {
							return err
						}
						if err := checkNameAvailable(db, &dbmodels.User{}, "user", name); err != nil {
							return err
						}

						seen := map[string]bool{}
						for _, line := range cmd.StringSlice("key") {
							key, err := newUserKey(line)
							if err != nil {
								return err
							}
							if seen[key.AuthorizedKey] {
								continue
							}
							seen[key.AuthorizedKey] = true
							if err := checkUserKeyUnused(db, key); err != nil {
								return err
							}
							if _, err := govalidator.ValidateStruct(key); err != nil {
								return err
							}
							user.Keys = append(user.Keys, &key)
						}

						inputGroups := cmd.StringSlice("group")
						if len(inputGroups) == 0 {
							inputGroups = []string{"default"}
						}
						if err := dbmodels.UserGroupsByIdentifiers(db, inputGroups).Find(&user.Groups).Error; err != nil {
							return err
						}
						if len(cmd.StringSlice("group")) > 0 {
							if err := checkUserGroupsFound(inputGroups, user.Groups); err != nil {
								return err
							}
						}

						// the user and its keys in a single statement (gorm
						// creates the associations in a transaction)
						if err := db.Create(&user).Error; err != nil {
							return err
						}
						if len(user.Keys) == 0 {
							fmt.Fprintf(s, "User %d created, without key: add one with 'userkey create %s'.\n", user.ID, user.Email)
						} else {
							fmt.Fprintf(s, "User %d created, with %d key(s).\n", user.ID, len(user.Keys))
						}
						return nil
					},
				}, {
					Name:      "invite",
					ArgsUsage: "<email>",
					Usage:     "Invites a new user",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a name to the user"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
						&cli.StringSliceFlag{Name: "group", Aliases: []string{"g"}, Usage: "Names or IDs of `USERGROUPS` (default: \"default\")"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() != 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						if actx.inviteDisabled {
							return errInviteDisabled
						}

						email := cmd.Args().First()
						valid := utils.ValidateEmail(email)
						if !valid {
							return fmt.Errorf("invalid email")
						}
						name := strings.Split(email, "@")[0]
						if cmd.String("name") != "" {
							name = cmd.String("name")
						}

						// the token is stored hashed: only shown here
						token, hashedToken, err := newInviteToken()
						if err != nil {
							return err
						}
						user := dbmodels.User{
							Name:        name,
							Email:       email,
							Comment:     cmd.String(FlagCommentName),
							InviteToken: hashedToken,
						}

						if _, err := govalidator.ValidateStruct(user); err != nil {
							return err
						}

						// user group
						inputGroups := cmd.StringSlice("group")
						if len(inputGroups) == 0 {
							inputGroups = []string{"default"}
						}
						if err := dbmodels.UserGroupsByIdentifiers(db, inputGroups).Find(&user.Groups).Error; err != nil {
							return err
						}
						if len(cmd.StringSlice("group")) > 0 {
							if err := checkUserGroupsFound(inputGroups, user.Groups); err != nil {
								return err
							}
						}

						// save the user in database
						if err := db.Create(&user).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "User %d created.\nTo associate this account with a key, use the following SSH user: 'invite:%s'.\n", user.ID, token)
						return nil
					},
				}, {
					Name:  "ls",
					Usage: "Lists users",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest user"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc").Preload("Groups").Preload("Roles").Preload("Keys")

						var total int64
						if err := db.Model(&dbmodels.User{}).Count(&total).Error; err != nil {
							return err
						}

						var users []dbmodels.User
						var err error

						if cmd.Bool(FlagLatestName) {
							var user dbmodels.User
							if err := query.First(&user).Error; err != nil {
								return err
							}
							users = append(users, user)
						} else {
							users, err = FetchPaginated[dbmodels.User](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.User) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, user := range users {
								fmt.Fprintln(s, user.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header(
							"ID",
							"Name",
							"Email",
							"Roles",
							"Keys",
							"Groups",
							"Updated",
							"Created",
							"Comment",
							"Invited",
						)
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s users", FormatCount(len(users), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, user := range users {
							groupNames := []string{}
							for _, userGroup := range user.Groups {
								groupNames = append(groupNames, userGroup.Name)
							}
							roleNames := []string{}
							for _, role := range user.Roles {
								roleNames = append(roleNames, role.Name)
							}
							if err := table.Append(
								fmt.Sprintf("%d", user.ID),
								user.Name,
								user.Email,
								strings.Join(roleNames, ", "),
								fmt.Sprintf("%d", len(user.Keys)),
								strings.Join(groupNames, ", "),
								utils.Time(user.UpdatedAt),
								utils.Time(user.CreatedAt),
								user.Comment,
								invitedLabel(user.InviteToken),
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more users",
					ArgsUsage: "USER...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var users []dbmodels.User
						if err := dbmodels.UsersByIdentifiers(db, cmd.Args().Slice()).Find(&users).Error; err != nil {
							return err
						}
						if err := checkAdminsLeft(db, userIDs(users)); err != nil {
							return err
						}

						return dbmodels.UsersByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.User{}).Error
					},
				}, {
					Name:      "update",
					Usage:     "Updates an existing user",
					ArgsUsage: "USER...",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: "Renames the user"},
						&cli.StringFlag{Name: "email", Aliases: []string{"e"}, Usage: "Updates the email"},
						&cli.BoolFlag{Name: "gen_invite", Aliases: []string{"G"}, Usage: "Generate a new invite token"},
						&cli.BoolFlag{Name: "remove_invite", Aliases: []string{"R"}, Usage: "Remove invite token"},
						&cli.StringSliceFlag{Name: "assign-role", Aliases: []string{"r"}, Usage: "Assign the user to new `USERROLES`"},
						&cli.StringSliceFlag{Name: "unassign-role", Aliases: []string{"ur"}, Usage: "Unassign the user from `USERROLES`"},
						&cli.StringSliceFlag{Name: "assign-group", Aliases: []string{"g"}, Usage: "Assign the user to new `USERGROUPS`"},
						&cli.StringSliceFlag{Name: "unassign-group", Aliases: []string{"ug"}, Usage: "Unassign the user from `USERGROUPS`"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						if cmd.Bool("gen_invite") && actx.inviteDisabled {
							return errInviteDisabled
						}

						var users []dbmodels.User
						if err := dbmodels.UsersByIdentifiers(db, cmd.Args().Slice()).Find(&users).Error; err != nil {
							return err
						}

						var unassignedRoles []dbmodels.UserRole
						if err := dbmodels.UserRolesByIdentifiers(db, cmd.StringSlice("unassign-role")).Find(&unassignedRoles).Error; err != nil {
							return err
						}
						for _, role := range unassignedRoles {
							if role.Name == UserAdminName {
								if err := checkAdminsLeft(db, userIDs(users)); err != nil {
									return err
								}
							}
						}

						if len(users) > 1 && cmd.String("email") != "" {
							return fmt.Errorf("cannot set --email when editing multiple users at once")
						}

						var newInvites []string
						tx := db.Begin()
						for _, user := range users {
							model := tx.Model(&user)
							// simple fields
							for _, fieldname := range []string{"name", "email", FlagCommentName} {
								if cmd.String(fieldname) != "" {
									if err := model.Update(fieldname, cmd.String(fieldname)).Error; err != nil {
										tx.Rollback()
										return err
									}
								}
							}

							// remove invite token
							if cmd.Bool("remove_invite") {
								if err := model.Update("invite_token", "").Error; err != nil {
									tx.Rollback()
									return err
								}
							}

							// generate an new invite token
							if cmd.Bool("gen_invite") {
								token, hashedToken, err := newInviteToken()
								if err != nil {
									tx.Rollback()
									return err
								}
								if err := model.Update("invite_token", hashedToken).Error; err != nil {
									tx.Rollback()
									return err
								}
								// stored hashed: only shown here
								newInvites = append(newInvites, fmt.Sprintf("User %q: use the following SSH user: 'invite:%s'.", user.Name, token))
							}

							// associations
							var appendGroups []dbmodels.UserGroup
							if err := dbmodels.UserGroupsByIdentifiers(db, cmd.StringSlice("assign-group")).Find(&appendGroups).Error; err != nil {
								tx.Rollback()
								return err
							}
							var deleteGroups []dbmodels.UserGroup
							if err := dbmodels.UserGroupsByIdentifiers(db, cmd.StringSlice("unassign-group")).Find(&deleteGroups).Error; err != nil {
								tx.Rollback()
								return err
							}

							groups := tx.Model(&user).Association("Groups")

							if err := groups.Append(&appendGroups); err != nil {
								tx.Rollback()
								return err
							}
							if len(deleteGroups) > 0 {
								if err := groups.Delete(deleteGroups); err != nil {
									tx.Rollback()
									return err
								}
							}
							var appendRoles []dbmodels.UserRole
							if err := dbmodels.UserRolesByIdentifiers(db, cmd.StringSlice("assign-role")).Find(&appendRoles).Error; err != nil {
								tx.Rollback()
								return err
							}
							var deleteRoles []dbmodels.UserRole
							if err := dbmodels.UserRolesByIdentifiers(db, cmd.StringSlice("unassign-role")).Find(&deleteRoles).Error; err != nil {
								tx.Rollback()
								return err
							}

							roles := tx.Model(&user).Association("Roles")

							if err := roles.Append(&appendRoles); err != nil {
								tx.Rollback()
								return err
							}
							if len(deleteRoles) > 0 {
								if err := roles.Delete(deleteRoles); err != nil {
									tx.Rollback()
									return err
								}
							}
						}
						if err := tx.Commit().Error; err != nil {
							return err
						}
						for _, line := range newInvites {
							fmt.Fprintln(s, line)
						}
						return nil
					},
				},
			},
		}, {
			Name:  "usergroup",
			Usage: "Manages user groups",
			Commands: []*cli.Command{
				{
					Name:  cmdCreateName,
					Usage: "Creates a new user group",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a name to the user group"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						userGroup := dbmodels.UserGroup{
							Name:    cmd.String("name"),
							Comment: cmd.String(FlagCommentName),
						}
						if userGroup.Name == "" {
							userGroup.Name = utils.GetRandomName(0)
						}

						if _, err := govalidator.ValidateStruct(userGroup); err != nil {
							return err
						}
						if err := checkNameAvailable(db, &dbmodels.UserGroup{}, "user group", userGroup.Name); err != nil {
							return err
						}

						userGroup.Users = []*dbmodels.User{myself}

						if err := db.Create(&userGroup).Error; err != nil {
							return err
						}
						fmt.Fprintf(s, "%d\n", userGroup.ID)
						return nil
					},
				}, {
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more user groups",
					ArgsUsage: "USERGROUP...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var userGroups []dbmodels.UserGroup
						if err := dbmodels.UserGroupsPreload(dbmodels.UserGroupsByIdentifiers(db, cmd.Args().Slice())).Find(&userGroups).Error; err != nil {
							return err
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(userGroups)
					},
				}, {
					Name:  "ls",
					Usage: "Lists user groups",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest user group"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc")

						var total int64
						if err := db.Model(&dbmodels.UserGroup{}).Count(&total).Error; err != nil {
							return err
						}

						var userGroups []dbmodels.UserGroup
						var err error

						if cmd.Bool(FlagLatestName) {
							var userGroup dbmodels.UserGroup
							if err := query.First(&userGroup).Error; err != nil {
								return err
							}
							userGroups = append(userGroups, userGroup)
						} else {
							userGroups, err = FetchPaginated[dbmodels.UserGroup](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.UserGroup) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, userGroup := range userGroups {
								fmt.Fprintln(s, userGroup.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header("ID", "Name", "Users", "Acls", "Update", "Create", "Comment")
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s user groups", FormatCount(len(userGroups), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, userGroup := range userGroups {
							usersCount := db.Model(userGroup).Association("Users").Count()
							aclsCount := db.Model(userGroup).Association("ACLs").Count()
							if err := table.Append(
								fmt.Sprintf("%d", userGroup.ID),
								userGroup.Name,
								fmt.Sprintf("%d", usersCount),
								fmt.Sprintf("%d", aclsCount),
								utils.Time(userGroup.UpdatedAt),
								utils.Time(userGroup.CreatedAt),
								userGroup.Comment,
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more user groups",
					ArgsUsage: "USERGROUP...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						return dbmodels.UserGroupsByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.UserGroup{}).Error
					},
				}, {
					Name:      "update",
					Usage:     "Updates a user group",
					ArgsUsage: "USERGROUP...",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: "name", Usage: "Assigns a new name to the user group"},
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var usergroups []*dbmodels.UserGroup
						if err := dbmodels.UserGroupsByIdentifiers(db, cmd.Args().Slice()).Find(&usergroups).Error; err != nil {
							return err
						}

						if len(usergroups) > 1 && cmd.String("name") != "" {
							return fmt.Errorf("cannot set --name when editing multiple usergroups at once")
						}

						tx := db.Begin()
						for _, usergroup := range usergroups {
							model := tx.Model(usergroup)
							// simple fields
							for _, fieldname := range []string{"name", FlagCommentName} {
								if cmd.String(fieldname) != "" {
									if err := model.Update(fieldname, cmd.String(fieldname)).Error; err != nil {
										tx.Rollback()
										return err
									}
								}
							}
						}
						return tx.Commit().Error
					},
				},
			},
		}, {
			Name:  "userkey",
			Usage: "Manages userkeys",
			Commands: []*cli.Command{
				{
					Name:      cmdCreateName,
					ArgsUsage: "<user ID or email>",
					Usage:     "Creates a new userkey for an existing user",
					Flags: []cli.Flag{
						&cli.StringFlag{Name: FlagCommentName, Usage: FlagCommentUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() != 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var user dbmodels.User
						if err := dbmodels.UsersByIdentifiers(db, cmd.Args().Slice()).First(&user).Error; err != nil {
							return fmt.Errorf("user %s does not exist ", cmd.Args().First())
						}

						var reader *bufio.Reader
						var xterm *term.Terminal
						if len(sshCommand) == 0 { // interactive mode
							xterm = term.NewTerminal(s, "Paste your key(s) and end with a blank line> ")
						} else {
							fmt.Fprintf(s, "Enter key(s):\n")
							reader = bufio.NewReader(s)
						}

						for {
							var text string
							var errReadline error
							if len(sshCommand) == 0 { // interactive mode
								text, errReadline = xterm.ReadLine()
							} else {
								text, errReadline = reader.ReadString('\n')
							}
							if errReadline != nil && errReadline != io.EOF {
								return errReadline
							}
							if text != "" && text != "\n" {
								key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
								if err != nil {
									return err
								}

								userkey := dbmodels.UserKey{
									User:          &user,
									Key:           key.Marshal(),
									Comment:       comment,
									AuthorizedKey: string(ssh.MarshalAuthorizedKey(key)),
								}
								if cmd.String(FlagCommentName) != "" {
									userkey.Comment = cmd.String(FlagCommentName)
								}

								if _, err := govalidator.ValidateStruct(userkey); err != nil {
									return err
								}

								if err := db.Transaction(func(tx *gorm.DB) error {
									// save the userkey in database
									if err := tx.Create(&userkey).Error; err != nil {
										return err
									}
									return tx.Model(&user).Update("invite_token", "").Error
								}); err != nil {
									return err
								}
								fmt.Fprintf(s, "%d\n", userkey.ID)

								if errReadline == io.EOF {
									return nil
								}
							} else {
								break
							}
						}
						return nil
					},
				}, {
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more userkeys",
					ArgsUsage: "USERKEY...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var userKeys []dbmodels.UserKey
						if err := dbmodels.UserKeysPreload(dbmodels.UserKeysByIdentifiers(db, cmd.Args().Slice())).Find(&userKeys).Error; err != nil {
							return err
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(userKeys)
					},
				}, {
					Name:  "ls",
					Usage: "Lists userkeys",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest user key"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						query := db.Order("id desc").Preload("User")

						var total int64
						if err := db.Model(&dbmodels.UserKey{}).Count(&total).Error; err != nil {
							return err
						}

						var userKeys []dbmodels.UserKey
						var err error

						if cmd.Bool(FlagLatestName) {
							var userKey dbmodels.UserKey
							if err := query.First(&userKey).Error; err != nil {
								return err
							}
							userKeys = append(userKeys, userKey)
						} else {
							userKeys, err = FetchPaginated[dbmodels.UserKey](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.UserKey) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, userKey := range userKeys {
								fmt.Fprintln(s, userKey.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header("ID", "User", "Updated", "Created", "Comment", "Fingerprint")
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s userkeys", FormatCount(len(userKeys), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, userkey := range userKeys {
							email := naMessage
							if userkey.User != nil {
								email = userkey.User.Email
							}

							pubUserkey, err := ssh.ParsePublicKey(userkey.Key)
							if err != nil {
								return err
							}

							if err := table.Append(
								fmt.Sprintf("%d", userkey.ID),
								email,
								utils.Time(userkey.UpdatedAt),
								utils.Time(userkey.CreatedAt),
								userkey.Comment,
								ssh.FingerprintSHA256(pubUserkey),
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more userkeys",
					ArgsUsage: "USERKEY...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}
						if err := dbmodels.UserKeysByIdentifiers(db, cmd.Args().Slice()).Find(&dbmodels.UserKey{}).Error; err != nil {
							var user dbmodels.User
							if err := dbmodels.UsersByIdentifiers(db, cmd.Args().Slice()).First(&user).Error; err != nil {
								return err
							}
							if err := dbmodels.UserKeysByUserID(db, []string{fmt.Sprint(user.ID)}).Find(&dbmodels.UserKey{}).Error; err != nil {
								return err
							}
							return dbmodels.UserKeysByUserID(db, []string{fmt.Sprint(user.ID)}).Unscoped().Delete(&dbmodels.UserKey{}).Error
						}
						return dbmodels.UserKeysByIdentifiers(db, cmd.Args().Slice()).Unscoped().Delete(&dbmodels.UserKey{}).Error
					},
				},
			},
		}, {
			Name:  "node",
			Usage: "Manages the sshportal instances sharing the database",
			Commands: []*cli.Command{
				{
					Name:  "ls",
					Usage: "Lists the instances, warning if the running ones don't have the same version",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: "Only display names"},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var nodes []dbmodels.Node
						if err := db.Order("name").Find(&nodes).Error; err != nil {
							return err
						}

						if cmd.Bool(FlagQuietName) {
							for _, node := range nodes {
								fmt.Fprintln(s, node.Name)
							}
							return nil
						}

						now := time.Now()
						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header(
							"Name",
							"State",
							"Version",
							"Git SHA",
							"Migration",
							"Bind",
							"Started",
							"Last seen",
						)
						versions := map[string][]string{}
						for _, node := range nodes {
							state := "stopped"
							if nodeAlive(node, now) {
								state = "running"
								versions[node.FullVersion()] = append(versions[node.FullVersion()], node.Name)
							}
							if err := table.Append(
								node.Name,
								state,
								node.Version,
								node.GitSha,
								node.Migration,
								node.BindAddr,
								utils.Time(node.StartedAt),
								utils.RelTime(node.LastSeenAt, now, "ago", ""),
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						caption := fmt.Sprintf("Total: %d nodes, %d running", len(nodes), countNodes(versions))
						table.Caption(tw.Caption{
							Text:  caption,
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						if warning := nodeVersionsWarning(versions); warning != "" {
							fmt.Fprintf(s, "%sWarning: %s%s\n", FgRed, warning, Reset)
						}
						return nil
					},
				}, {
					Name:      "rm",
					Usage:     "Removes one or more stopped instances (a running one would register again)",
					ArgsUsage: "NODE...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						return removeNodes(db, cmd.Args().Slice(), time.Now())
					},
				},
			},
		}, {
			Name:  "session",
			Usage: "Manages sessions",
			Commands: []*cli.Command{
				{
					Name:      FlagInspectName,
					Usage:     "Shows detailed information on one or more sessions",
					ArgsUsage: "SESSION...",
					Action: func(c context.Context, cmd *cli.Command) error {
						if cmd.NArg() < 1 {
							return cli.ShowSubcommandHelp(cmd)
						}

						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						var sessions []dbmodels.Session
						if err := dbmodels.SessionsPreload(dbmodels.SessionsByIdentifiers(db, cmd.Args().Slice())).Find(&sessions).Error; err != nil {
							return err
						}

						enc := json.NewEncoder(s)
						enc.SetIndent("", "  ")
						return enc.Encode(sessions)
					},
				}, {
					Name:  "ls",
					Usage: "Lists sessions",
					Flags: []cli.Flag{
						&cli.BoolFlag{Name: FlagLatestName, Aliases: []string{"l"}, Usage: "Show the latest session"},
						&cli.BoolFlag{Name: "active", Aliases: []string{"a"}, Usage: "Show only active session"},
						&cli.BoolFlag{Name: FlagQuietName, Aliases: []string{"q"}, Usage: FlagQuietUsage},
						&cli.IntFlag{Name: FlagLimitName, Aliases: []string{"n"}, Value: FlagLimitDefault, Usage: FlagLimitUsage},
					},
					Action: func(c context.Context, cmd *cli.Command) error {
						if err := myself.CheckRoles([]string{UserAdminName}); err != nil {
							return err
						}

						limit := cmd.Int(FlagLimitName)
						status := []string{string(dbmodels.SessionStatusActive), string(dbmodels.SessionStatusClosed), string(dbmodels.SessionStatusUnknown)}

						if cmd.Bool("active") {
							status = status[:1]
						}
						query := db.Order("id desc").Where("status in (?)", status).Preload("User").Preload("Host")

						var total int64
						if err := db.Model(&dbmodels.Session{}).Where("status in (?)", status).Count(&total).Error; err != nil {
							return err
						}

						var sessions []dbmodels.Session
						var err error

						if cmd.Bool(FlagLatestName) {
							var session dbmodels.Session
							if err := query.First(&session).Error; err != nil {
								return err
							}
							sessions = append(sessions, session)
						} else {
							sessions, err = FetchPaginated[dbmodels.Session](
								query,
								limit,
								defaultBatchSize,
								func(a dbmodels.Session) uint { return a.ID },
							)
							if err != nil {
								return err
							}
						}

						if cmd.Bool(FlagQuietName) {
							for _, session := range sessions {
								fmt.Fprintln(s, session.ID)
							}
							return nil
						}

						table := tablewriter.NewTable(s,
							tablewriter.WithRendition(tw.Rendition{
								Symbols: tw.NewSymbols(tw.StyleRounded),
							}),
						)
						table.Header(
							"ID",
							"User",
							"Host",
							"Node",
							"Status",
							"Start",
							"Duration",
							"Error",
							"Comment",
						)
						table.Caption(tw.Caption{
							Text:  fmt.Sprintf("Total: %s sessions", FormatCount(len(sessions), total)),
							Spot:  tw.SpotBottomCenter,
							Align: tw.AlignCenter,
						})
						for _, session := range sessions {
							duration := sessionDuration(session, time.Now())
							hostname := naMessage
							if session.Host != nil {
								hostname = session.Host.Name
							}
							username := naMessage
							if session.User != nil {
								username = session.User.Name
							}
							node := naMessage
							if session.Node != "" {
								node = session.Node
							}
							if err := table.Append(
								fmt.Sprintf("%d", session.ID),
								username,
								hostname,
								node,
								session.Status,
								utils.Time(session.CreatedAt),
								duration,
								wrapText(session.ErrMsg, 30),
								session.Comment,
							); err != nil {
								return fmt.Errorf("can't add data to the row: %v", err)
							}
						}
						if err := table.Render(); err != nil {
							return fmt.Errorf("table rendering failed: %v", err)
						}
						return nil
					},
				},
			},
		}, {
			Name:  "version",
			Usage: "Shows the SSHPortal version information",
			Action: func(c context.Context, cmd *cli.Command) error {
				fmt.Fprintf(s, "%s\n", version)
				return nil
			},
		}, {
			Name:  "exit",
			Usage: "Exit",
			Action: func(c context.Context, cmd *cli.Command) error {
				return cli.Exit("", 0)
			},
		},
	}

	if len(sshCommand) == 0 { // interactive mode
		xterm := term.NewTerminal(s, "config> ")
		for {
			line, err := xterm.ReadLine()
			if err != nil {
				return err
			}

			words, err := utils.SplitPosix(line)
			if err != nil {
				fmt.Fprint(s, "syntax error.\n")
				continue
			}
			if len(words) == 1 && strings.ToLower(words[0]) == "exit" {
				return s.Exit(0)
			}
			if len(words) == 0 {
				continue
			}
			if err := refreshMyself(); err != nil {
				if errors.Is(err, errAccessRevoked) {
					log.Printf("Shell closed: sshUser=%q remote=%q: %v", s.User(), s.RemoteAddr(), err)
					return err
				}
				// database error: this command is refused, not the shell
				fmt.Fprintf(s, "error: can't check your access: %v\n", err)
				continue
			}
			dbmodels.NewEvent("shell", words[0]).SetAuthor(myself).SetArg("interactive", true).SetArg("args", words[1:]).Log(db)
			if err := app.Run(context.Background(), append([]string{"config"}, words...)); err != nil {
				fmt.Fprintf(s, "error: %v\n", err)
			}
		}
	} else { // uninteractive mode
		if err := refreshMyself(); err != nil {
			return cli.Exit(err, 1)
		}
		dbmodels.NewEvent("shell", sshCommand[0]).SetAuthor(myself).SetArg("interactive", false).SetArg("args", sshCommand[1:]).Log(db)
		if err := app.Run(context.Background(), append([]string{"config"}, sshCommand...)); err != nil {
			return cli.Exit(err, 1)
		}
	}

	return nil
}

func wrapText(in string, length int) string {
	if len(in) <= length {
		return in
	}
	return in[0:length-3] + "..."
}

// parseInputURL parses the connection URL of a host: ssh only (the scheme is
// optional), and without password since sshportal connects with a key.
func parseInputURL(input string) (*url.URL, error) {
	if !strings.Contains(input, "://") {
		input = "ssh://" + input
	}
	u, err := url.Parse(input)
	if err != nil {
		return nil, err
	}
	if dbmodels.BastionScheme(u.Scheme) != dbmodels.BastionSchemeSSH {
		return nil, fmt.Errorf("unsupported scheme %q: only ssh is supported", u.Scheme)
	}
	if u.User != nil {
		if _, set := u.User.Password(); set {
			return nil, fmt.Errorf("passwords are not supported in the URL: sshportal connects to the hosts with a key (--key)")
		}
	}
	return u, nil
}

func parseOptionalTime(input string) (*time.Time, error) {
	if input != "" {
		parsed, err := time.ParseInLocation("2006-01-02 15:04", input, time.Local)
		if err != nil {
			return nil, err
		}
		return &parsed, nil
	}
	return nil, nil
}

func FormatCount(fetched int, total int64) string {
	if int64(fetched) < total {
		return fmt.Sprintf("%d/%d", fetched, total)
	}
	return fmt.Sprintf("%d", total)
}

// FetchPaginated retrieves records in batches, using cursor-based
// pagination on the ID (avoids costly OFFSETs on large tables).
// limit == 0 will fetch all data (with batchSize).
// limit > 0 will stop as soon as `limit` results are fetched.
func FetchPaginated[T any](
	queryBuilder *gorm.DB,
	limit int,
	batchSize int,
	getID func(T) uint,
) ([]T, error) {

	var results []T
	var lastID uint = 0

	for limit == 0 || len(results) < limit {
		fetchSize := batchSize

		if limit > 0 {
			if remaining := limit - len(results); remaining < fetchSize {
				fetchSize = remaining
			}
		}

		var batch []T
		query := queryBuilder.Limit(fetchSize)
		if lastID != 0 {
			query = query.Where("id < ?", lastID)
		}
		if err := query.Find(&batch).Error; err != nil {
			return nil, err
		}

		if len(batch) == 0 {
			break
		}

		results = append(results, batch...)
		lastID = getID(batch[len(batch)-1])

		if len(batch) < fetchSize {
			break
		}
	}

	return results, nil
}

// checkNameAvailable returns a clear error when an object of the model's table
// already has this name (instead of the error of the unique index).
func checkNameAvailable(db *gorm.DB, model interface{}, kind, name string) error {
	var count int64
	if err := db.Unscoped().Model(model).Where("name = ?", name).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("a %s named %q already exists", kind, name)
	}
	return nil
}

// checkAdminsLeft refuses to remove the users of userIDs, or their admin role,
// when it would leave no admin: nobody could administrate sshportal anymore.
func checkAdminsLeft(db *gorm.DB, userIDs []uint) error {
	var admins []uint
	if err := db.Table("user_user_roles").
		Joins("JOIN user_roles ON user_roles.id = user_user_roles.user_role_id").
		Where("user_roles.name = ?", UserAdminName).
		Pluck("user_user_roles.user_id", &admins).Error; err != nil {
		return err
	}
	removed := map[uint]bool{}
	for _, id := range userIDs {
		removed[id] = true
	}
	touched, left := false, 0
	for _, id := range admins {
		if removed[id] {
			touched = true
		} else {
			left++
		}
	}
	if touched && left == 0 {
		return fmt.Errorf("this would leave no admin: give the admin role to another user first")
	}
	return nil
}

func userIDs(users []dbmodels.User) []uint {
	ids := make([]uint, 0, len(users))
	for _, user := range users {
		ids = append(ids, user.ID)
	}
	return ids
}
