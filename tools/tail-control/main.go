// Command tail-control streams authenticated, uncompressed MapResponse frames to its parent.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"tailscale.com/control/controlbase"
	"tailscale.com/control/controlhttp/controlhttpcommon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Pin the wire version alongside the supported MapResponse schema in Rust.
const version = 115
const maxFrame = 4 << 20

var invalid = errors.New("invalid control input or response")

type config struct {
	ControlURL string             `json:"control_url"`
	MachineKey key.MachinePrivate `json:"machine_private"`
	NodeKey    key.NodePublic     `json:"node_public"`
	AuthKey    string             `json:"auth_key"`
	Hostname   string             `json:"hostname"`
	Endpoints  []netip.AddrPort   `json:"endpoints"`
}

func bounded(r io.Reader, n int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, n+1))
	if e != nil || int64(len(b)) > n {
		return nil, invalid
	}
	return b, nil
}

func origin(s string) (string, error) {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", invalid
	}
	return "https://" + u.Host, nil
}

// The 101 response body owns the buffered upgrade bytes. The underlying TLS
// connection supplies deadlines to controlbase without discarding those bytes.
type upgraded struct {
	net.Conn
	body io.ReadWriteCloser
}

func (c upgraded) Read(p []byte) (int, error)  { return c.body.Read(p) }
func (c upgraded) Write(p []byte) (int, error) { return c.body.Write(p) }
func (c upgraded) Close() error                { return c.body.Close() }

// EarlyNoise is optional. Delay the peek until HTTP/2 starts reading so its
// client preface can be sent even if the server waits for it before SETTINGS.
type earlyConn struct {
	net.Conn
	r       *bufio.Reader
	started bool
}

func (c *earlyConn) Read(p []byte) (int, error) {
	if !c.started {
		h, e := c.r.Peek(9)
		if e != nil {
			return 0, e
		}
		if string(h[:5]) == "\xff\xff\xffTS" {
			n := binary.BigEndian.Uint32(h[5:])
			if n > 64<<10 {
				return 0, invalid
			}
			_, _ = c.r.Discard(9)
			if _, e = io.CopyN(io.Discard, c.r, int64(n)); e != nil {
				return 0, e
			}
		}
		c.started = true
	}
	return c.r.Read(p)
}

func open(ctx context.Context, url string, machine key.MachinePrivate, roots *x509.CertPool) (*http2.ClientConn, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}, MaxResponseHeaderBytes: 64 << 10, DisableCompression: true}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/key?v=%d", url, version), nil)
	if e != nil {
		return nil, e
	}
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	b, e := bounded(res.Body, 64<<10)
	res.Body.Close()
	var keys tailcfg.OverTLSPublicKeyResponse
	if e != nil || res.StatusCode != 200 || json.Unmarshal(b, &keys) != nil || keys.PublicKey.IsZero() {
		return nil, invalid
	}
	init, cont, e := controlbase.ClientDeferred(machine, keys.PublicKey, version)
	if e != nil {
		return nil, e
	}
	var conn net.Conn
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn }}
	req, e = http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "POST", url+"/ts2021", nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", controlhttpcommon.UpgradeHeaderValue)
	req.Header.Set(controlhttpcommon.HandshakeHeaderName, base64.StdEncoding.EncodeToString(init))
	res, e = tr.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	rw, ok := res.Body.(io.ReadWriteCloser)
	if !ok || conn == nil || res.StatusCode != 101 || !strings.EqualFold(res.Header.Get("Upgrade"), controlhttpcommon.UpgradeHeaderValue) {
		res.Body.Close()
		return nil, invalid
	}
	noise, e := cont(ctx, upgraded{conn, rw})
	if e != nil {
		rw.Close()
		return nil, e
	}
	t := &http2.Transport{MaxHeaderListSize: 64 << 10, DisableCompression: true}
	cc, e := t.NewClientConn(&earlyConn{Conn: noise, r: bufio.NewReader(noise)})
	if e != nil {
		noise.Close()
		return nil, e
	}
	return cc, nil
}

func post(ctx context.Context, cc *http2.ClientConn, u string, node key.NodePublic, payload any) (io.ReadCloser, error) {
	b, e := json.Marshal(payload)
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(b))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(tailcfg.LBHeader, node.String())
	res, e := cc.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, invalid
	}
	return res.Body, nil
}

func run(ctx context.Context, cfg config, out io.Writer, roots *x509.CertPool) error {
	u, e := origin(cfg.ControlURL)
	if e != nil || cfg.NodeKey.IsZero() || cfg.MachineKey.IsZero() || cfg.AuthKey == "" || cfg.Hostname == "" || len(cfg.Hostname) > 253 || len(cfg.Endpoints) > 32 {
		return invalid
	}
	login, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cc, e := open(login, u, cfg.MachineKey, roots)
	if e != nil {
		return e
	}
	defer cc.Close()
	var logID [32]byte
	if _, e = rand.Read(logID[:]); e != nil {
		return e
	}
	host := &tailcfg.Hostinfo{IPNVersion: "ClashNext", OS: runtime.GOOS, Hostname: cfg.Hostname, BackendLogID: hex.EncodeToString(logID[:])}
	body, e := post(login, cc, u+"/machine/register", cfg.NodeKey, &tailcfg.RegisterRequest{Version: version, NodeKey: cfg.NodeKey, Auth: &tailcfg.RegisterResponseAuth{AuthKey: cfg.AuthKey}, Hostinfo: host, Ephemeral: true})
	if e != nil {
		return e
	}
	b, e := bounded(body, 64<<10)
	body.Close()
	var reg tailcfg.RegisterResponse
	if e != nil || json.Unmarshal(b, &reg) != nil || !reg.MachineAuthorized || reg.Error != "" || reg.NodeKeyExpired || reg.AuthURL != "" || len(reg.NodeKeySignature) != 0 {
		return invalid
	}
	// At version >= 68 a streaming request is read-only. Publish direct WG
	// endpoint metadata in the short update first, on the same Noise session.
	body, e = post(login, cc, u+"/machine/map", cfg.NodeKey, &tailcfg.MapRequest{Version: version, NodeKey: cfg.NodeKey, Hostinfo: host, Endpoints: cfg.Endpoints, OmitPeers: true})
	if e != nil {
		return e
	}
	_, e = bounded(body, maxFrame)
	body.Close()
	if e != nil {
		return e
	}
	// Deadlines for the whole stream also cover a server that stops mid-frame.
	stream, stop := context.WithCancel(ctx)
	defer stop()
	watchdog := time.AfterFunc(120*time.Second, stop)
	defer watchdog.Stop()
	// Match controlclient: servers may ignore streaming endpoint metadata, but
	// those that still consume it must not see our just-published endpoints vanish.
	body, e = post(stream, cc, u+"/machine/map", cfg.NodeKey, &tailcfg.MapRequest{Version: version, NodeKey: cfg.NodeKey, Hostinfo: host, Endpoints: cfg.Endpoints, Stream: true, KeepAlive: true})
	if e != nil {
		return e
	}
	defer body.Close()
	for {
		var h [4]byte
		if _, e = io.ReadFull(body, h[:]); e != nil {
			return e
		}
		n := binary.LittleEndian.Uint32(h[:])
		if n == 0 || n > maxFrame {
			return invalid
		}
		b := make([]byte, n)
		if _, e = io.ReadFull(body, b); e != nil {
			return e
		}
		if _, e = out.Write(h[:]); e != nil {
			return e
		}
		if _, e = out.Write(b); e != nil {
			return e
		}
		watchdog.Reset(120 * time.Second)
	}
}

func main() {
	// All external errors and rejected server bodies may contain credentials.
	log.SetOutput(io.Discard)
	b, e := bounded(os.Stdin, 16<<10)
	var cfg config
	if e != nil || json.Unmarshal(b, &cfg) != nil || run(context.Background(), cfg, os.Stdout, nil) != nil {
		fmt.Fprintln(os.Stderr, "tail-control session ended")
		os.Exit(1)
	}
}
