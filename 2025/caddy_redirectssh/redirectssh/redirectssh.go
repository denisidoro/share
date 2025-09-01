package redirectssh

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/crypto/ssh"
)

func init() {
	caddy.RegisterModule(RedirectSSH{})
}

// RedirectSSH implements a handler that asks a remote server via SSH where to redirect.
type RedirectSSH struct {
	Host       string `json:"host,omitempty"`
	User       string `json:"user,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	RemoteCmd  string `json:"remote_cmd,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// CaddyModule returns the Caddy module info.
func (RedirectSSH) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.redirectssh",
		New: func() caddy.Module { return new(RedirectSSH) },
	}
}

// Provision loads resources
func (rs *RedirectSSH) Provision(ctx caddy.Context) error {
	if rs.TimeoutSec == 0 {
		rs.TimeoutSec = 5
	}
	return nil
}

// Validate ensures all required fields are set.
func (rs *RedirectSSH) Validate() error {
	if rs.Host == "" {
		return fmt.Errorf("host is required")
	}
	if rs.User == "" {
		return fmt.Errorf("user is required")
	}
	if rs.KeyPath == "" {
		return fmt.Errorf("key_path is required")
	}
	if rs.RemoteCmd == "" {
		return fmt.Errorf("remote_cmd is required")
	}
	return nil
}

// ServeHTTP runs the handler logic.
func (rs RedirectSSH) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// read private key
	key, err := os.ReadFile(rs.KeyPath)
	if err != nil {
		return fmt.Errorf("reading private key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return fmt.Errorf("parsing private key: %v", err)
	}

	sshConfig := &ssh.ClientConfig{
		User:            rs.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // ⚠️ for production, verify host key
		Timeout:         time.Duration(rs.TimeoutSec) * time.Second,
	}

	client, err := ssh.Dial("tcp", rs.Host, sshConfig)
	if err != nil {
		return fmt.Errorf("dial ssh: %v", err)
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("new session: %v", err)
	}
	defer session.Close()

	cmd := fmt.Sprintf("%s %s", rs.RemoteCmd, strings.TrimPrefix(r.URL.Path, "/"))
	stdout, err := session.StdoutPipe()
	if err != nil {
		return err
	}

	if err := session.Start(cmd); err != nil {
		return fmt.Errorf("run remote cmd: %v", err)
	}

	scanner := bufio.NewScanner(stdout)
	var redirectURL string
	if scanner.Scan() {
		redirectURL = scanner.Text()
	}
	session.Wait()

	if redirectURL == "" {
		// fallback
		return next.ServeHTTP(w, r)
	}

	http.Redirect(w, r, redirectURL, http.StatusFound)
	return nil
}

// UnmarshalCaddyfile sets up the module from Caddyfile
func (rs *RedirectSSH) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "host":
				if !d.NextArg() {
					return d.ArgErr()
				}
				rs.Host = d.Val()
			case "user":
				if !d.NextArg() {
					return d.ArgErr()
				}
				rs.User = d.Val()
			case "key_path":
				if !d.NextArg() {
					return d.ArgErr()
				}
				rs.KeyPath = d.Val()
			case "remote_cmd":
				if !d.NextArg() {
					return d.ArgErr()
				}
				rs.RemoteCmd = d.Val()
			case "timeout_sec":
				if !d.NextArg() {
					return d.ArgErr()
				}
				fmt.Sscan(d.Val(), &rs.TimeoutSec)
			default:
				return d.Errf("unknown directive: %s", d.Val())
			}
		}
	}
	return nil
}

// Interface guards
var (
	_ caddyhttp.MiddlewareHandler = (*RedirectSSH)(nil)
	_ caddy.Validator             = (*RedirectSSH)(nil)
	_ caddyfile.Unmarshaler       = (*RedirectSSH)(nil)
)
