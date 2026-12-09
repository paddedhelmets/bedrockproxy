// Command lanrelay is a transparent relay for NetherNet LAN signaling with a
// decrypted trace of every datagram in both directions.
//
// It forwards datagrams between a LAN bind and one upstream host without
// interpreting them, so it carries signaling across game versions, including
// packet types it does not know. Use it to see what a client and a server
// actually exchange, or as a drop-in path while diagnosing a join.
//
//	lanrelay -listen :7551 -upstream 192.168.1.2:7551
//
// Each LAN client is relayed through its own socket to the upstream. The
// trace prints one line per datagram, decoded as far as the packet type is
// understood; -capture also writes every forwarded datagram as hex.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/paddedhelmets/bedrockproxy/netherproxy"
)

func main() {
	var listen, upstream, capture string
	var peerTTL time.Duration
	var quiet bool
	flag.StringVar(&listen, "listen", ":7551", "UDP address clients send discovery and signaling to")
	flag.StringVar(&upstream, "upstream", "", "UDP address of the upstream NetherNet LAN host (host:port)")
	flag.DurationVar(&peerTTL, "peer-ttl", 30*time.Second, "drop per-client upstream sockets idle for this long")
	flag.StringVar(&capture, "capture", "", "also write every forwarded datagram to this file, one '<direction> <hex>' per line")
	flag.BoolVar(&quiet, "quiet", false, "do not print the trace")
	flag.Parse()
	if upstream == "" {
		fmt.Fprintln(os.Stderr, "-upstream is required")
		os.Exit(2)
	}
	up, err := net.ResolveUDPAddr("udp4", upstream)
	if err != nil {
		log.Fatalf("resolve upstream: %v", err)
	}
	down, err := net.ListenUDP("udp4", mustResolve(listen))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	fmt.Fprintf(os.Stderr, "lanrelay: %s <-> %s (transparent, trace %s)\n", down.LocalAddr(), up,
		map[bool]string{true: "off", false: "on"}[quiet])

	var capMu sync.Mutex
	var capFile *os.File
	if capture != "" {
		f, err := os.Create(capture)
		if err != nil {
			log.Fatalf("capture: %v", err)
		}
		capFile = f
		defer f.Close()
	}
	// record writes a forwarded datagram to the capture file.
	record := func(dir string, b []byte) {
		if capFile == nil {
			return
		}
		capMu.Lock()
		defer capMu.Unlock()
		fmt.Fprintf(capFile, "%s %x\n", dir, b)
	}

	type peer struct {
		conn   *net.UDPConn
		client *net.UDPAddr
		seen   time.Time
	}
	var mu sync.Mutex
	peers := map[string]*peer{}

	// peerFor returns the client's upstream socket, creating it on first contact.
	peerFor := func(client *net.UDPAddr) (*peer, error) {
		mu.Lock()
		if p, ok := peers[client.String()]; ok {
			p.seen = time.Now()
			mu.Unlock()
			return p, nil
		}
		mu.Unlock()
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return nil, err
		}
		p := &peer{conn: conn, client: client, seen: time.Now()}
		mu.Lock()
		if existing, ok := peers[client.String()]; ok { // lost a creation race
			mu.Unlock()
			_ = conn.Close()
			return existing, nil
		}
		peers[client.String()] = p
		mu.Unlock()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if !from.IP.Equal(up.IP) || from.Port != up.Port {
					continue
				}
				raw := append([]byte(nil), buf[:n]...)
				trace(quiet, "S->C", raw)
				record("S->C", raw)
				_, _ = down.WriteToUDP(raw, client)
			}
		}()
		return p, nil
	}

	go func() {
		for {
			time.Sleep(peerTTL / 2)
			mu.Lock()
			for k, p := range peers {
				if time.Since(p.seen) > peerTTL {
					_ = p.conn.Close()
					delete(peers, k)
				}
			}
			mu.Unlock()
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, client, err := down.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("read: %v", err)
		}
		raw := append([]byte(nil), buf[:n]...)
		trace(quiet, "C->S", raw)
		record("C->S", raw)
		p, err := peerFor(client)
		if err != nil {
			log.Printf("upstream socket for %s: %v", client, err)
			continue
		}
		if _, err := p.conn.WriteToUDP(raw, up); err != nil {
			log.Printf("forward from %s: %v", client, err)
		}
	}
}

// trace prints one decoded line per datagram.
func trace(quiet bool, dir string, b []byte) {
	if quiet {
		return
	}
	stamp := time.Now().Format("15:04:05.000")
	p, err := netherproxy.OpenDiscovery(b)
	if err != nil {
		fmt.Printf("%s %s raw=%d bytes (%v) %x\n", stamp, dir, len(b), err, b)
		return
	}
	fmt.Printf("%s %s %s\n", stamp, dir, netherproxy.DescribeDiscovery(p))
}

func mustResolve(addr string) *net.UDPAddr {
	resolved, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		log.Fatalf("resolve %q: %v", addr, err)
	}
	return resolved
}
