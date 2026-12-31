package bastion // import "github.com/alterway/sshportal/pkg/bastion"

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync"
	"testing"

	"github.com/alterway/sshportal/pkg/dbmodels"
	gliderssh "github.com/tailscale/gliderssh"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

// testContext is a gliderssh.Context for the tests of the handlers.
type testContext struct {
	context.Context
	sync.Mutex
	user   string
	values map[any]any
}

func newTestContext(user string) *testContext {
	return &testContext{Context: context.Background(), user: user, values: map[any]any{}}
}

func (c *testContext) Value(key any) any {
	if v, ok := c.values[key]; ok {
		return v
	}
	return c.Context.Value(key)
}
func (c *testContext) SetValue(key, value any) { c.values[key] = value }
func (c *testContext) User() string            { return c.user }
func (c *testContext) SessionID() string       { return "test" }
func (c *testContext) ClientVersion() string   { return "SSH-2.0-test" }
func (c *testContext) ServerVersion() string   { return "SSH-2.0-sshportal" }
func (c *testContext) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 50000}
}
func (c *testContext) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
}
func (c *testContext) Permissions() *gliderssh.Permissions { return &gliderssh.Permissions{} }

var _ gliderssh.Context = (*testContext)(nil)

// createTestUser creates a user of the default group, with a new key.
func createTestUser(t *testing.T, db *gorm.DB, name string) (dbmodels.User, dbmodels.UserKey, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("%v", err)
	}
	var group dbmodels.UserGroup
	if err := db.Where("name = ?", "default").First(&group).Error; err != nil {
		t.Fatalf("default user group: %v", err)
	}
	user := dbmodels.User{Name: name, Email: name + "@example.org", Groups: []*dbmodels.UserGroup{&group}}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	key := dbmodels.UserKey{Key: sshPub.Marshal(), AuthorizedKey: string(ssh.MarshalAuthorizedKey(sshPub)), UserID: user.ID}
	if err := db.Create(&key).Error; err != nil {
		t.Fatalf("create key: %v", err)
	}
	return user, key, sshPub
}

// createTestHost creates a host of the default group, with the default key.
func createTestHost(t *testing.T, db *gorm.DB, name string) dbmodels.Host {
	t.Helper()
	var group dbmodels.HostGroup
	if err := db.Where("name = ?", "default").First(&group).Error; err != nil {
		t.Fatalf("default host group: %v", err)
	}
	var key dbmodels.SSHKey
	if err := db.Where("name = ?", "default").First(&key).Error; err != nil {
		t.Fatalf("default key: %v", err)
	}
	host := dbmodels.Host{Name: name, URL: "ssh://root@" + name + ".example.org", Groups: []*dbmodels.HostGroup{&group}, SSHKeyID: key.ID}
	if err := db.Create(&host).Error; err != nil {
		t.Fatalf("create host: %v", err)
	}
	return host
}
