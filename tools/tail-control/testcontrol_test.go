package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func loopbackControl(t *testing.T) (*testcontrol.Server, *x509.CertPool) {
	t.Helper()
	s := &testcontrol.Server{RequireAuthKey: rand.Text(), DERPMap: &tailcfg.DERPMap{}, Logf: logger.Discard}
	https := httptest.NewUnstartedServer(s)
	s.HTTPTestServer = https
	https.StartTLS()
	t.Cleanup(https.Close)
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	return s, roots
}

func loopbackNode(s *testcontrol.Server, name, endpoint string) config {
	return config{
		ControlURL: s.BaseURL(), MachineKey: key.NewMachine(), NodeKey: key.NewNode().Public(),
		AuthKey: s.RequireAuthKey, Hostname: name, Endpoints: []netip.AddrPort{netip.MustParseAddrPort(endpoint)},
	}
}

// Read run's parent-facing output through a pipe so each assertion can wait for
// a complete frame before triggering the next control-plane change.
func mapStream(t *testing.T, ctx context.Context, cfg config, roots *x509.CertPool) io.Reader {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	r, w := io.Pipe()
	stop := context.AfterFunc(ctx, func() { r.CloseWithError(ctx.Err()) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.CloseWithError(run(ctx, cfg, w, roots))
	}()
	t.Cleanup(func() {
		cancel()
		stop()
		r.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("map stream did not stop")
		}
	})
	return r
}

func nextMap(t *testing.T, r io.Reader) tailcfg.MapResponse {
	t.Helper()
	var size uint32
	if binary.Read(r, binary.LittleEndian, &size) != nil || size == 0 || size > maxFrame {
		t.Fatal("missing or invalid map frame header")
	}
	b := make([]byte, size)
	var m tailcfg.MapResponse
	if _, err := io.ReadFull(r, b); err != nil || json.Unmarshal(b, &m) != nil {
		t.Fatal("incomplete or invalid map frame")
	}
	return m
}

func TestUpstreamControlPeerLifecycle(t *testing.T) {
	s, roots := loopbackControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	peer := loopbackNode(s, "peer", "127.0.0.1:31001")
	self := nextMap(t, mapStream(t, ctx, peer, roots)).Node
	if self == nil || self.ID == 0 || self.Key != peer.NodeKey || self.Machine != peer.MachineKey.Public() || !self.MachineAuthorized {
		t.Fatal("control did not register the peer's Noise machine and node identities")
	}

	observer := loopbackNode(s, "observer", "127.0.0.1:31002")
	stream := mapStream(t, ctx, observer, roots)
	initial := nextMap(t, stream)
	if initial.Node == nil || initial.Node.Key != observer.NodeKey || len(initial.Peers) != 1 ||
		initial.Peers[0].ID != self.ID || initial.Peers[0].Key != peer.NodeKey || !slices.Equal(initial.Peers[0].Endpoints, peer.Endpoints) {
		t.Fatal("observer did not receive the registered peer with its published endpoint")
	}

	// The control accepts endpoint updates only from the registered machine.
	changed := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:31003")}
	update := func(machine key.MachinePrivate) error {
		cc, err := open(ctx, peer.ControlURL, machine, roots)
		if err != nil {
			t.Fatal("could not open endpoint update session")
		}
		defer cc.Close()
		body, err := post(ctx, cc, peer.ControlURL+"/machine/map", peer.NodeKey, &tailcfg.MapRequest{
			Version: version, NodeKey: peer.NodeKey, OmitPeers: true, Endpoints: changed,
		})
		if err != nil {
			return err
		}
		defer body.Close()
		if _, err := bounded(body, maxFrame); err != nil {
			t.Fatal("incomplete endpoint update response")
		}
		return nil
	}
	if err := update(observer.MachineKey); !errors.Is(err, invalid) || !slices.Equal(s.Node(peer.NodeKey).Endpoints, peer.Endpoints) {
		t.Fatal("control did not reject the mismatched node and machine identities")
	}
	if update(peer.MachineKey) != nil {
		t.Fatal("control rejected the registered peer's endpoint update")
	}
	// The observer receives the automatic full map on its existing stream.
	updated := nextMap(t, stream)
	if len(updated.Peers) != 1 || updated.Peers[0].ID != self.ID || updated.Peers[0].Key != peer.NodeKey || !slices.Equal(updated.Peers[0].Endpoints, changed) {
		t.Fatal("observer did not receive the replacement endpoint for the same peer")
	}

	// testcontrol exposes removal deltas via its incremental-map test API.
	if !s.AddRawMapResponse(observer.NodeKey, &tailcfg.MapResponse{PeersRemoved: []tailcfg.NodeID{self.ID}}) {
		t.Fatal("observer was not subscribed for withdrawal")
	}
	removed := nextMap(t, stream)
	if !slices.Equal(removed.PeersRemoved, []tailcfg.NodeID{self.ID}) || len(removed.Peers) != 0 || len(removed.PeersChanged) != 0 {
		t.Fatal("observer did not receive the withdrawal delta for the updated peer")
	}
}

func TestUpstreamControlRefusesLogin(t *testing.T) {
	for _, mode := range []string{"wrong-auth-key", "pending-local-auth", "expired-node-key"} {
		t.Run(mode, func(t *testing.T) {
			s, roots := loopbackControl(t)
			cfg := loopbackNode(s, "refused", "127.0.0.1:31004")
			switch mode {
			case "wrong-auth-key":
				cfg.AuthKey += "-invalid"
			case "pending-local-auth":
				s.RequireAuth = true
			case "expired-node-key":
				s.SetExpireAllNodes(true)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var out bytes.Buffer
			if err := run(ctx, cfg, &out, roots); !errors.Is(err, invalid) || out.Len() != 0 {
				t.Fatal("failed registration must reject the session without emitting maps")
			}
			node := s.Node(cfg.NodeKey)
			if mode == "wrong-auth-key" {
				if node != nil {
					t.Fatal("control registered a node with an incorrect auth key")
				}
			} else if node == nil || node.Machine != cfg.MachineKey.Public() || len(node.Endpoints) != 0 {
				t.Fatal("expected registration without endpoint publication")
			}
		})
	}
}
