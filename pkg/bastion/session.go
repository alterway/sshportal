package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/alterway/sshportal/pkg/dbmodels"
	"github.com/alterway/sshportal/pkg/utils"
	gliderssh "github.com/tailscale/gliderssh"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

type sessionConfig struct {
	Addr         string
	LogsLocation string
	ClientConfig *ssh.ClientConfig
	LoggingMode  string
}

// errConnectHost is reported to the client when the host can't be reached.
var errConnectHost = fmt.Errorf("can't connect to the host")

// multiChannelHandler connects to the host through its hops (configs, the
// host last), opens the channel there, then accepts the channel of the
// client and pipes them. A failure before is reported to the client by the
// rejection of its channel: an accepted channel would have to be closed and
// its requests read, or they block the whole connection.
func multiChannelHandler(conn *ssh.ServerConn, newChan ssh.NewChannel, ctx gliderssh.Context, configs []sessionConfig, sessionID uint) error {
	channelType := newChan.ChannelType()
	var extraData []byte
	switch channelType {
	case "session":
		extraData = []byte{}
	case "direct-tcpip":
		d := logTunnelForwardData{}
		if err := ssh.Unmarshal(newChan.ExtraData(), &d); err != nil {
			rejectChannel(newChan, ssh.ConnectionFailed, err)
			return err
		}
		extraData = newChan.ExtraData()
	default:
		rejectChannel(newChan, ssh.UnknownChannelType, fmt.Errorf("unsupported channel type"))
		return nil
	}

	// the details of the failures (addresses...) are only logged and
	// recorded with the session
	client, closeClients, err := dialHops(configs)
	defer closeClients()
	if err != nil {
		rejectChannel(newChan, ssh.ConnectionFailed, errConnectHost)
		return err
	}

	rch, rreqs, err := client.OpenChannel(channelType, extraData)
	if err != nil {
		rejectChannel(newChan, ssh.ConnectionFailed, errConnectHost)
		return err
	}
	lch, lreqs, err := newChan.Accept()
	if err != nil {
		_ = rch.Close()
		go ssh.DiscardRequests(rreqs)
		return nil
	}

	user := conn.User()
	actx := ctx.Value(authContextKey).(*authContext)
	username := actx.user.Name
	// pipe everything
	return pipe(lreqs, rreqs, lch, rch, configs[len(configs)-1], user, username, sessionID, newChan)
}

// dialHops connects to the first host of configs, then to each next one
// through the previous. It returns the client of the last host, and a
// function closing all the connections, to call even on error.
func dialHops(configs []sessionConfig) (*ssh.Client, func(), error) {
	var clients []*ssh.Client
	closeClients := func() {
		for i := len(clients) - 1; i >= 0; i-- {
			_ = clients[i].Close()
		}
	}
	for _, config := range configs {
		var client *ssh.Client
		if len(clients) == 0 {
			c, err := ssh.Dial("tcp", config.Addr, config.ClientConfig)
			if err != nil {
				return nil, closeClients, err
			}
			client = c
		} else {
			rconn, err := clients[len(clients)-1].Dial("tcp", config.Addr)
			if err != nil {
				return nil, closeClients, err
			}
			ncc, chans, reqs, err := ssh.NewClientConn(rconn, config.Addr, config.ClientConfig)
			if err != nil {
				_ = rconn.Close()
				return nil, closeClients, err
			}
			client = ssh.NewClient(ncc, chans, reqs)
		}
		clients = append(clients, client)
	}
	if len(clients) == 0 {
		return nil, closeClients, fmt.Errorf("no host to connect to")
	}
	return clients[len(clients)-1], closeClients, nil
}

// rejectChannel rejects a channel of the client, with the error as message.
func rejectChannel(newChan ssh.NewChannel, reason ssh.RejectionReason, err error) {
	if err := newChan.Reject(reason, err.Error()); err != nil {
		log.Printf("failed to reject channel: %v", err)
	}
}

func pipe(lreqs, rreqs <-chan *ssh.Request, lch, rch ssh.Channel, sessConfig sessionConfig, user string, username string, sessionID uint, newChan ssh.NewChannel) error {
	defer func() {
		_ = lch.Close()
		_ = rch.Close()
	}()

	// quit gets one message from each of the (at most 4) goroutines below,
	// and errch keeps the first error only: a goroutine never blocks on
	// them, even once pipe has returned
	errch := make(chan error, 1)
	quit := make(chan string, 4)
	sendErr := func(err error) {
		select {
		case errch <- err:
		default:
		}
	}
	channeltype := newChan.ChannelType()

	var logWriter = newDiscardWriteCloser()
	if sessConfig.LoggingMode != "disabled" {
		filename := filepath.Join(sessConfig.LogsLocation, fmt.Sprintf("%s-%s-%s-%d-%s", user, username, channeltype, sessionID, time.Now().Format(time.RFC3339)))
		f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0440)
		if err != nil {
			// the requests of the channels are read until they are closed
			go ssh.DiscardRequests(lreqs)
			go ssh.DiscardRequests(rreqs)
			return fmt.Errorf("can't open log file: %v", err)
		}
		defer func() {
			_ = f.Close()
		}()
		log.Printf("Session %v is recorded in %v", channeltype, filename)
		logWriter = f
	}

	if channeltype == "session" {
		switch sessConfig.LoggingMode {
		case "input":
			wrappedrch := NewLogChannel(rch, logWriter)
			go func(quit chan string) {
				_, _ = io.Copy(lch, rch)
				quit <- "rch"
			}(quit)
			go func(quit chan string) {
				_, _ = io.Copy(wrappedrch, lch)
				quit <- "lch"
			}(quit)
		default: // everything, disabled
			wrappedlch := NewLogChannel(lch, logWriter)
			go func(quit chan string) {
				_, _ = io.Copy(wrappedlch, rch)
				quit <- "rch"
			}(quit)
			go func(quit chan string) {
				_, _ = io.Copy(rch, lch)
				quit <- "lch"
			}(quit)
		}
	}
	if channeltype == "direct-tcpip" {
		d := logTunnelForwardData{}
		if err := ssh.Unmarshal(newChan.ExtraData(), &d); err != nil {
			go ssh.DiscardRequests(lreqs)
			go ssh.DiscardRequests(rreqs)
			return err
		}
		wrappedlch := newLogTunnel(lch, logWriter, d.SourceHost)
		wrappedrch := newLogTunnel(rch, logWriter, d.DestinationHost)
		go func(quit chan string) {
			_, _ = io.Copy(wrappedlch, rch)
			quit <- "rch"
		}(quit)

		go func(quit chan string) {
			_, _ = io.Copy(wrappedrch, lch)
			quit <- "lch"
		}(quit)
	}

	go func(quit chan string) {
		for req := range lreqs {
			b, err := rch.SendRequest(req.Type, req.WantReply, req.Payload)
			if req.Type == "exec" {
				wrappedlch := NewLogChannel(lch, logWriter)
				req.Payload = append(req.Payload, []byte("\n")...)
				if _, err := wrappedlch.LogWrite(req.Payload); err != nil {
					log.Printf("failed to write log: %v", err)
				}
			}

			if err != nil {
				sendErr(err)
			}
			if err2 := req.Reply(b, nil); err2 != nil {
				sendErr(err2)
			}
		}
		quit <- "lreqs"
	}(quit)

	go func(quit chan string) {
		for req := range rreqs {
			b, err := lch.SendRequest(req.Type, req.WantReply, req.Payload)
			if err != nil {
				sendErr(err)
			}
			if err2 := req.Reply(b, nil); err2 != nil {
				sendErr(err2)
			}
		}
		quit <- "rreqs"
	}(quit)

	lchEOF, rchEOF, lchClosed, rchClosed := false, false, false, false
	for {
		select {
		case err := <-errch:
			return err
		case q := <-quit:
			switch q {
			case "lch":
				lchEOF = true
				_ = rch.CloseWrite()
			case "rch":
				rchEOF = true
				_ = lch.CloseWrite()
			case "lreqs":
				lchClosed = true
			case "rreqs":
				rchClosed = true
			}

			if lchEOF && lchClosed && !rchClosed {
				if err := rch.Close(); err != nil {
					log.Printf("failed to close session channel: %v", err)
				}
			}

			if rchEOF && rchClosed && !lchClosed {
				if err := lch.Close(); err != nil {
					// https://github.com/golang/go/issues/38115
					if err != io.EOF {
						log.Printf("failed to close session log channel: %v", err)
					}
				}
			}

			if lchEOF && rchEOF && lchClosed && rchClosed {
				return nil
			}
		}
	}
}

func newDiscardWriteCloser() io.WriteCloser { return &discardWriteCloser{io.Discard} }

type discardWriteCloser struct {
	io.Writer
}

func (discardWriteCloser) Close() error {
	return nil
}

// SessionCleanupConfig configures the periodic cleanup of the closed sessions.
type SessionCleanupConfig struct {
	// Interval between two cleanups (0 to disable them)
	Interval time.Duration
	// Retention of the closed sessions
	Retention time.Duration
	// BatchSize: sessions deleted per transaction (0 for a single DELETE)
	BatchSize int
	// BatchPause between two batches
	BatchPause time.Duration
}

// cleanupProgressEvery: number of deleted sessions between two progress logs
const cleanupProgressEvery = 100000

// Sessions are already logged (audit logs + session logs)
// so there is no need to keep them in DB indefinitely.
//
// They are deleted by batches, each in its own transaction, so that a big
// cleanup (the first one on an old database) doesn't make a huge transaction
// (on a Galera cluster, a huge writeset blocking or failing the replication);
// a cleanup interrupted (sshportal stopped) only rolls back its current batch
// and is finished by the next one. Returns the number of deleted sessions.
func cleanupOldSessions(db *gorm.DB, config SessionCleanupConfig) int64 {
	if config.Retention <= 0 {
		return 0
	}
	threshold := time.Now().Add(-config.Retention)
	// COALESCE(stopped_at, updated_at) < threshold, written so that the
	// (status, stopped_at) index is used instead of a full scan
	expired := func() *gorm.DB {
		return db.Unscoped().Model(&dbmodels.Session{}).Where(
			"status = ? AND (stopped_at < ? OR (stopped_at IS NULL AND updated_at < ?))",
			string(dbmodels.SessionStatusClosed), threshold, threshold,
		)
	}

	var total int64
	if config.BatchSize <= 0 {
		result := expired().Delete(&dbmodels.Session{})
		if result.Error != nil {
			log.Printf("Error: failed to cleanup old sessions: %v", result.Error)
			return 0
		}
		total = result.RowsAffected
	} else {
		nextProgress := int64(cleanupProgressEvery)
		for {
			// ids first, then a DELETE on them: LIMIT in a DELETE or in an
			// IN (subquery) isn't supported by every database; no ORDER BY,
			// so that the database stops at the first matching rows
			var ids []uint
			if err := expired().Limit(config.BatchSize).Pluck("id", &ids).Error; err != nil {
				log.Printf("Error: failed to cleanup old sessions (after %d deleted): %v", total, err)
				break
			}
			if len(ids) == 0 {
				break
			}
			result := db.Unscoped().Where("id IN ?", ids).Delete(&dbmodels.Session{})
			if result.Error != nil {
				log.Printf("Error: failed to cleanup old sessions (after %d deleted): %v", total, result.Error)
				break
			}
			total += result.RowsAffected
			if len(ids) < config.BatchSize {
				break
			}
			if total >= nextProgress {
				log.Printf("info: cleaning up old sessions: %d deleted so far", total)
				nextProgress = total + cleanupProgressEvery
			}
			time.Sleep(config.BatchPause)
		}
	}
	return total
}

// runSessionCleanup runs one cleanup of the old sessions and logs its result.
func runSessionCleanup(db *gorm.DB, config SessionCleanupConfig) {
	if total := cleanupOldSessions(db, config); total > 0 {
		log.Printf("info: cleaned up %d session(s) older than %v", total, config.Retention)
	}
}

func StartSessionCleanupJob(db *gorm.DB, config SessionCleanupConfig) {
	if config.Interval <= 0 {
		log.Printf("info: session cleanup disabled (interval=%v)", config.Interval)
		return
	}

	go func() {
		runSessionCleanup(db, config)

		ticker := time.NewTicker(config.Interval)
		defer ticker.Stop()
		for range ticker.C {
			runSessionCleanup(db, config)
		}
	}()
}

// sessionDuration is the duration of a session shown by `session ls`: until
// now while it is active, unknown when it was closed without stop date (by
// the startup of its instance or the removal of its node: the real end isn't
// known).
func sessionDuration(session dbmodels.Session, now time.Time) string {
	var end time.Time
	switch {
	case session.StoppedAt != nil && !session.StoppedAt.IsZero():
		end = *session.StoppedAt
	case session.Status == string(dbmodels.SessionStatusActive):
		end = now
	default:
		return "unknown"
	}
	return strings.Replace(utils.RelTime(session.CreatedAt, end, "", ""), "now", "1 second", 1)
}
