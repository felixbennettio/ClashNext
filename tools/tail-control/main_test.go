package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"tailscale.com/control/controlbase"
	"tailscale.com/control/controlhttp/controlhttpcommon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestControlSession(t *testing.T) {
	for _, mode := range []string{"stream", "pending", "wrong-noise-key", "untrusted-tls"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config{MachineKey: key.NewMachine(), NodeKey: key.NewNode().Public(), AuthKey: "fixture-auth", Hostname: "fixture"}
			serverKey := key.NewMachine()
			mux := http.NewServeMux()
			var registered, mapped atomic.Bool
			var want bytes.Buffer
			for _, f := range []string{`{"Node":{"ID":1}}`, `{"PeersRemoved":[2]}`} {
				binary.Write(&want, binary.LittleEndian, uint32(len(f)))
				want.WriteString(f)
			}
			inner := http.NewServeMux()
			inner.HandleFunc("/machine/register", func(w http.ResponseWriter, r *http.Request) {
				var reg tailcfg.RegisterRequest
				if r.ProtoMajor != 2 || json.NewDecoder(r.Body).Decode(&reg) != nil || reg.Auth == nil || reg.Auth.AuthKey != cfg.AuthKey || reg.NodeKey != cfg.NodeKey || reg.Version != version {
					t.Error("unexpected encrypted registration")
					http.Error(w, "invalid", 400)
					return
				}
				registered.Store(true)
				if mode == "pending" {
					io.WriteString(w, `{"MachineAuthorized":true,"AuthURL":"https://invalid.example/"}`)
				} else {
					io.WriteString(w, `{"MachineAuthorized":true}`)
				}
			})
			inner.HandleFunc("/machine/map", func(w http.ResponseWriter, r *http.Request) {
				var m tailcfg.MapRequest
				if !registered.Load() || json.NewDecoder(r.Body).Decode(&m) != nil || m.NodeKey != cfg.NodeKey || m.Compress != "" {
					t.Error("unexpected map request")
					http.Error(w, "invalid", 400)
					return
				}
				if m.OmitPeers && !m.Stream {
					return
				}
				if !m.Stream || !m.KeepAlive {
					t.Error("expected streaming maps")
					return
				}
				mapped.Store(true)
				w.Write(want.Bytes())
			})
			mux.HandleFunc("/key", func(w http.ResponseWriter, r *http.Request) {
				k := serverKey
				if mode == "wrong-noise-key" {
					k = key.NewMachine()
				}
				json.NewEncoder(w).Encode(tailcfg.OverTLSPublicKeyResponse{PublicKey: k.Public()})
			})
			mux.HandleFunc("/ts2021", func(w http.ResponseWriter, r *http.Request) {
				init, e := base64.StdEncoding.DecodeString(r.Header.Get(controlhttpcommon.HandshakeHeaderName))
				if e != nil {
					http.Error(w, "invalid", 400)
					return
				}
				raw, rw, e := w.(http.Hijacker).Hijack()
				if e != nil {
					return
				}
				defer raw.Close()
				rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n")
				rw.Flush()
				noise, e := controlbase.Server(r.Context(), raw, serverKey, init)
				if e != nil {
					return
				}
				defer noise.Close()
				if noise.Peer() != cfg.MachineKey.Public() {
					t.Error("machine identity mismatch")
					return
				}
				noise.Write([]byte("\xff\xff\xffTS\x00\x00\x00\x02{}"))
				new(http2.Server).ServeConn(noise, &http2.ServeConnOpts{Handler: inner})
			})
			s := httptest.NewTLSServer(mux)
			defer s.Close()
			cfg.ControlURL = s.URL
			roots := x509.NewCertPool()
			if mode != "untrusted-tls" {
				roots.AddCert(s.Certificate())
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var out bytes.Buffer
			e := run(ctx, cfg, &out, roots)
			if mode == "stream" {
				if !errors.Is(e, io.EOF) || !mapped.Load() || !bytes.Equal(want.Bytes(), out.Bytes()) {
					t.Fatal("authenticated maps missing or truncated")
				}
				return
			}
			if e == nil || out.Len() != 0 || mapped.Load() || registered.Load() != (mode == "pending") {
				t.Fatal("unexpected data after failed authentication")
			}
		})
	}
}

func TestOrigin(t *testing.T) {
	for _, s := range []string{"http://host", "https://secret@host", "https://host/?secret", "https://host/path", "https://host/#fragment"} {
		if _, e := origin(s); e == nil {
			t.Fatal("accepted unsafe control URL")
		}
	}
}
