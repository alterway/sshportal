package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testChannel is an ssh.Channel: Read blocks until it is closed, the
// requests sent fail.
type testChannel struct {
	once   sync.Once
	closed chan struct{}
}

func newTestChannel() *testChannel { return &testChannel{closed: make(chan struct{})} }

func (c *testChannel) Read([]byte) (int, error) { <-c.closed; return 0, io.EOF }
func (c *testChannel) Write(b []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, io.EOF
	default:
		return len(b), nil
	}
}
func (c *testChannel) Close() error      { c.once.Do(func() { close(c.closed) }); return nil }
func (c *testChannel) CloseWrite() error { return nil }
func (c *testChannel) SendRequest(string, bool, []byte) (bool, error) {
	return false, errors.New("request failed")
}
func (c *testChannel) Stderr() io.ReadWriter { return c }

// testNewChannel is an ssh.NewChannel recording whether it was accepted or
// rejected.
type testNewChannel struct {
	channelType string
	accepted    bool
	rejected    ssh.RejectionReason
}

func (c *testNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	c.accepted = true
	return newTestChannel(), make(chan *ssh.Request), nil
}
func (c *testNewChannel) Reject(reason ssh.RejectionReason, _ string) error {
	c.rejected = reason
	return nil
}
func (c *testNewChannel) ChannelType() string { return c.channelType }
func (c *testNewChannel) ExtraData() []byte   { return nil }

// A host that can't be reached rejects the channel of the client, instead
// of accepting it and leaving it open with its requests unread.
func TestMultiChannelHandlerUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("%v", err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens there anymore

	newChan := &testNewChannel{channelType: "session"}
	configs := []sessionConfig{{Addr: addr, ClientConfig: &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: time.Second}}}
	if err := multiChannelHandler(nil, newChan, nil, configs, 1); err == nil {
		t.Errorf("no error for an unreachable host")
	}
	if newChan.accepted || newChan.rejected != ssh.ConnectionFailed {
		t.Errorf("channel accepted=%v rejected=%v, want rejected with ConnectionFailed", newChan.accepted, newChan.rejected)
	}
}

// pipe returns on the first request error: its goroutines must not stay
// blocked on its channels once the SSH channels are closed.
func TestPipeNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 20 {
		lch, rch := newTestChannel(), newTestChannel()
		lreqs, rreqs := make(chan *ssh.Request, 3), make(chan *ssh.Request, 3)
		for range 3 {
			lreqs <- &ssh.Request{Type: "env"}
			rreqs <- &ssh.Request{Type: "env"}
		}
		err := pipe(lreqs, rreqs, lch, rch, sessionConfig{LoggingMode: "disabled"}, "user", "user", 1, &testNewChannel{channelType: "session"})
		if err == nil {
			t.Fatalf("no error for the failed requests")
		}
		// the SSH library closes the request channels of closed channels
		close(lreqs)
		close(rreqs)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines left blocked by pipe", n-before)
	}
}
