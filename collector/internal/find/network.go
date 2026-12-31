package find

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MostAddresses bounds one job, whatever the service asks for.
const MostAddresses = 4096

var Ports = []int{22, 25, 110, 143, 443, 465, 587, 636, 853, 993, 995, 5432, 5671, 6443, 8443, 8883, 9443}

// Limits are set in the local file. The service can ask for less, never for more.
type Limits struct{ Connections, PerSecond int }

// Net asks the network. Every connection goes through dial, which obeys the limits and the stop signal.
type Net struct {
	Scope  *Scope
	Limits Limits
	tick   *time.Ticker
	places chan struct{}
	Opened atomic.Int64
}

func (n *Net) dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	if !n.Scope.Allows(address.Addr()) { // checked again at the last moment
		return nil, errors.New("outside the allowed networks")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-n.tick.C:
	}
	n.Opened.Add(1)
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", address.String())
	if err == nil {
		context.AfterFunc(ctx, func() { conn.Close() }) // an emergency stop also ends what is under way
	}
	return conn, err
}

// Scan looks at every allowed address in the networks. Found items go to `out` as they appear.
func (n *Net) Scan(ctx context.Context, networks []netip.Prefix, ports []int, out func(Item), progress func(done, total int)) error {
	n.tick, n.places = time.NewTicker(time.Second/time.Duration(max(n.Limits.PerSecond, 1))), make(chan struct{}, max(n.Limits.Connections, 1))
	defer n.tick.Stop()
	targets := []netip.AddrPort{}
	hosts := 0
	for _, network := range networks {
		for a := network.Masked().Addr(); network.Contains(a); a = a.Next() {
			if !n.Scope.Allows(a) {
				continue
			}
			if hosts++; hosts > MostAddresses {
				return fmt.Errorf("more than %d addresses in one job", MostAddresses)
			}
			for _, p := range ports {
				targets = append(targets, netip.AddrPortFrom(a, uint16(p)))
			}
		}
	}
	if len(targets) == 0 {
		return errors.New("none of these addresses is allowed by the local settings of this collector")
	}
	var wait sync.WaitGroup
	var done atomic.Int64
	for _, t := range targets {
		select {
		case <-ctx.Done():
			wait.Wait()
			return ctx.Err()
		case n.places <- struct{}{}:
		}
		wait.Add(1)
		go func() {
			defer func() { recover(); <-n.places; wait.Done() }() // a strange answer must not end the program
			for _, item := range n.look(ctx, t) {
				out(item)
			}
			if d := done.Add(1); d%50 == 0 || int(d) == len(targets) {
				progress(int(d), len(targets))
			}
		}()
	}
	wait.Wait()
	return ctx.Err()
}

var starttls = map[uint16]string{25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 5432: "postgres"}

func (n *Net) look(ctx context.Context, t netip.AddrPort) []Item {
	conn, err := n.dial(ctx, t)
	if err != nil {
		return nil
	}
	place, key := t.Addr().String(), strconv.Itoa(int(t.Port()))
	how := starttls[t.Port()]
	conn.SetDeadline(time.Now().Add(1200 * time.Millisecond)) // servers of SSH and mail speak first
	first := make([]byte, 4)
	if how != "postgres" {
		if _, err := io.ReadFull(conn, first); err == nil {
			switch string(first) {
			case "SSH-":
				defer conn.Close()
				if item, ok := ssh(conn, place, key); ok {
					return []Item{item}
				}
				return []Item{unknown(place, key)}
			case "220 ", "220-":
				how = "smtp"
			case "* OK":
				how = "imap"
			case "+OK ":
				how = "pop3"
			}
		}
	}
	conn.Close()
	if items := n.tls(ctx, t, how); items != nil {
		return items
	}
	return []Item{unknown(place, key)}
}

func unknown(place, key string) Item {
	return Item{"port", place, key, map[string]any{"port": atoi(key)}}
}
func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// upgrade asks a mail or database server to begin TLS.
func upgrade(conn net.Conn, how string) error {
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	if how == "" {
		return nil
	}
	if how == "postgres" {
		if _, err := conn.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
			return err
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(conn, b); err != nil || b[0] != 'S' {
			return errors.New("no TLS")
		}
		return nil
	}
	in := bufio.NewReaderSize(conn, 4096)
	line := func(last func(string) bool) (string, error) {
		for i := 0; i < 50; i++ {
			s, err := in.ReadString('\n')
			if err != nil || last(s) {
				return s, err
			}
		}
		return "", errors.New("too many lines")
	}
	say := func(text string, last func(string) bool, ok string) error {
		if text != "" {
			if _, err := conn.Write([]byte(text + "\r\n")); err != nil {
				return err
			}
		}
		if s, err := line(last); err != nil || !strings.HasPrefix(s, ok) {
			return errors.New("no TLS")
		}
		return nil
	}
	any := func(string) bool { return true }
	switch how {
	case "smtp":
		end := func(s string) bool { return len(s) > 3 && s[3] == ' ' }
		return errors.Join(say("", end, "220"), say("EHLO quantumguard.invalid", end, "250"), say("STARTTLS", end, "220"))
	case "imap":
		return errors.Join(say("", any, "* OK"), say("a STARTTLS", func(s string) bool { return strings.HasPrefix(s, "a ") }, "a OK"))
	case "pop3":
		return errors.Join(say("", any, "+OK"), say("STLS", any, "+OK"))
	}
	return errors.New("unknown")
}

func (n *Net) open(ctx context.Context, t netip.AddrPort, how string) (net.Conn, error) {
	conn, err := n.dial(ctx, t)
	if err == nil {
		if err = upgrade(conn, how); err != nil {
			conn.Close()
		}
	}
	return conn, err
}

func (n *Net) tls(ctx context.Context, t netip.AddrPort, how string) []Item {
	place, key := t.Addr().String(), strconv.Itoa(int(t.Port()))
	try := func(version uint16, ciphers []uint16, wantChain bool) (*answer, error) {
		conn, err := n.open(ctx, t, how)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return ask(conn, version, ciphers, "", wantChain)
	}
	versions, unclear, ciphers := []string{}, []string{}, map[string]string{}
	var leaf *answer
	best := uint16(0)
	spoke := false // did it ever speak TLS?
	for _, v := range []uint16{tls13, tls12, tls11, tls10, ssl30} {
		list := allSuites()
		if v == tls13 {
			list = []uint16{0x1301, 0x1302, 0x1303}
		}
		a, err := try(v, list, true)
		if err == nil || errors.Is(err, errRefused) {
			spoke = true
		}
		if err != nil {
			if !errors.Is(err, errRefused) {
				unclear = append(unclear, versionNames[v])
			}
			if !spoke && v == tls10 { // old servers just hang up on newer questions, so ask down to TLS 1.0 before giving up
				return nil
			}
			continue
		}
		versions = append(versions, versionNames[v])
		ciphers[versionNames[v]] = tls.CipherSuiteName(a.cipher)
		if v != tls13 && best == 0 {
			best = v
		}
		if leaf == nil && (len(a.chain) > 0 || a.unreadable > 0) {
			leaf = a
		}
	}
	if len(versions) == 0 {
		return nil
	}
	weak := []string{}
	if best != 0 {
		for name, list := range suites {
			if name == "cbc" { // not a finding by itself, so not worth a connection
				continue
			}
			if _, err := try(best, list, false); err == nil {
				weak = append(weak, name)
			}
		}
		sort.Strings(weak)
	}
	data := map[string]any{"port": int(t.Port()), "starttls": how, "versions": versions, "no_clear_answer": unclear, "chosen": ciphers, "weak": weak, "post_quantum": "no", "group": ""}
	if versions[0] == versionNames[tls13] {
		state, err := n.handshake(ctx, t, how, true)
		if err == nil {
			data["post_quantum"], data["group"] = "negotiated", state.CurveID.String()
		} else if remote := (*net.OpError)(nil); !(errors.As(err, &remote) && remote.Op == "remote error") {
			data["post_quantum"] = "unknown"
		}
	}
	items := []Item{}
	where := place + ":" + key
	if leaf == nil {
		if state, err := n.handshake(ctx, t, how, false); err == nil {
			leaf = &answer{chain: state.PeerCertificates}
		}
	}
	if leaf != nil {
		if len(leaf.chain) > 0 {
			c := Certificate(place, where, leaf.chain[0])
			data["certificate"] = c.Data["sha256"]
			items = append(items, c)
		} else {
			data["certificate_unreadable"] = true
		}
	}
	return append(items, Item{"tls", place, key, data})
}

// handshake completes a real one. The certificate is not checked: we record it, we do not trust it, and send nothing.
func (n *Net) handshake(ctx context.Context, t netip.AddrPort, how string, postQuantum bool) (*tls.ConnectionState, error) {
	conn, err := n.open(ctx, t, how)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	config := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	if postQuantum {
		config.MinVersion, config.CurvePreferences = tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	}
	c := tls.Client(conn, config)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := c.ConnectionState()
	return &state, nil
}

// ssh reads the lists that every SSH server sends before anyone signs in. We never try to sign in.
func ssh(conn net.Conn, place, key string) (Item, bool) {
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	in := bufio.NewReaderSize(conn, 1<<16)
	banner, err := in.ReadString('\n')
	if err != nil || len(banner) > 300 {
		return Item{}, false
	}
	if _, err := conn.Write([]byte("SSH-2.0-QuantumGuard_Collector\r\n")); err != nil {
		return Item{}, false
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(in, head); err != nil {
		return Item{}, false
	}
	size := binary.BigEndian.Uint32(head)
	if size < 20 || size > 35000 {
		return Item{}, false
	}
	body := make([]byte, size-1)
	if _, err := io.ReadFull(in, body); err != nil || body[0] != 20 {
		return Item{}, false
	}
	lists, rest := [][]string{}, body[17:]
	for len(lists) < 6 && len(rest) >= 4 {
		n := binary.BigEndian.Uint32(rest)
		if uint64(len(rest)) < 4+uint64(n) {
			return Item{}, false
		}
		names := []string{}
		for _, s := range strings.Split(string(rest[4:4+n]), ",") {
			if s != "" && len(names) < 60 {
				names = append(names, cut(s, 80))
			}
		}
		lists, rest = append(lists, names), rest[4+n:]
	}
	if len(lists) < 6 {
		return Item{}, false
	}
	return Item{"ssh", place, key, map[string]any{"port": atoi(key), "software": cut("SSH-"+banner, 100), "key_exchange": lists[0], "host_keys": lists[1], "ciphers": lists[3], "macs": lists[5]}}, true
}
