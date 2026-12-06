// CI peer for one TCP and one UDP echo exchange over authenticated Mieru sessions.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	api "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/protocol"
)

const timeout = 15 * time.Second

var loopback = net.IPv4(127, 0, 0, 1)

type peer struct {
	tcp, udp int
	sessions, tcpReplies, udpReplies atomic.Int32
}

func port(s string) int {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		log.Fatal("invalid echo port")
	}
	return p
}

func (p *peer) serve(c net.Conn) error {
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	var header [3]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return err
	}
	var dst model.AddrSpec
	if err := dst.ReadFromSocks5(c); err != nil {
		return err
	}
	if header[0] != constant.Socks5Version || header[2] != 0 || !dst.IP.Equal(loopback) {
		return fmt.Errorf("unexpected nested SOCKS request")
	}
	var network string
	switch {
	case header[1] == constant.Socks5ConnectCmd && dst.Port == p.tcp:
		network = "tcp4"
	case header[1] == constant.Socks5UDPAssociateCmd && dst.Port == p.udp:
		network = "udp4"
	default:
		return fmt.Errorf("destination outside fixture")
	}
	echo, err := net.DialTimeout(network, dst.String(), timeout)
	if err != nil {
		return err
	}
	defer echo.Close()
	echo.SetDeadline(time.Now().Add(timeout))
	if _, err = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return err
	}
	if network == "tcp4" {
		if _, err = io.CopyN(echo, c, int64(len("tcp ping"))); err != nil {
			return err
		}
		_, err = io.CopyN(c, echo, int64(len("tcp pong")))
		if err == nil {
			p.tcpReplies.Add(1)
		}
		return err
	}
	packets := api.NewUDPAssociateWrapper(api.NewPacketOverStreamTunnel(c))
	var buf [512]byte
	n, addr, err := packets.ReadFrom(buf[:])
	if err != nil {
		return err
	}
	if addr.String() != dst.String() {
		return fmt.Errorf("unexpected UDP packet destination %v", addr)
	}
	if _, err = echo.Write(buf[:n]); err != nil {
		return err
	}
	n, err = echo.Read(buf[:])
	if err != nil {
		return err
	}
	_, err = packets.WriteTo(buf[:n], addr)
	if err == nil {
		p.udpReplies.Add(1)
	}
	return err
}

func main() {
	if len(os.Args) != 4 {
		log.Fatal("expected TCP echo port, UDP echo port and stats file")
	}
	p := &peer{tcp: port(os.Args[1]), udp: port(os.Args[2])}
	user, password := "fixture", "mieru-peer-fixture"
	mux := protocol.NewMux(false).SetServerUsers(map[string]*appctlpb.User{
		user: {Name: &user, Password: &password},
	}).SetEndpoints([]protocol.UnderlayProperties{
		protocol.NewUnderlayProperties(common.DefaultMTU, common.StreamTransport, &net.TCPAddr{IP: loopback}, nil),
	})
	if err := mux.Start(); err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			conn, err := mux.Accept()
			if err != nil {
				log.Fatal(err)
			}
			p.sessions.Add(1)
			go func(c net.Conn) {
				if err := p.serve(c); err != nil {
					log.Print(err)
				}
			}(conn)
		}
	}()
	// The parent closes stdin after cn exits. Each case gets a fresh process.
	io.Copy(io.Discard, os.Stdin)
	stats, err := json.Marshal(map[string]int64{
		"sessions": int64(p.sessions.Load()), "bad_keys": cipher.ServerFailedIterateDecrypt.Load(),
		"tcp": int64(p.tcpReplies.Load()), "udp": int64(p.udpReplies.Load()),
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[3], stats, 0600); err != nil {
		log.Fatal(err)
	}
}
