package find

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestScope(t *testing.T) {
	allow, _ := Prefixes([]string{"10.0.0.0/8", "0.0.0.0/0", "::/0", "192.168.1.5"})
	deny, _ := Prefixes([]string{"10.9.0.0/16"})
	s := &Scope{allow, deny}
	for address, want := range map[string]bool{"10.1.2.3": true, "192.168.1.5": true, "172.16.0.1": true, "100.64.0.1": true, "fd12::1": true,
		"10.9.1.1": false, "8.8.8.8": false, "127.0.0.1": false, "169.254.169.254": false, "224.0.0.1": false, "::1": false, "fe80::1": false, "::ffff:10.1.2.3": false, "2001:db8::1": false, "fd00:ec2::254": false, "100.100.100.200": false} {
		if got := s.Allows(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	if (&Scope{}).Allows(netip.MustParseAddr("10.0.0.1")) {
		t.Error("an empty list must allow nothing")
	}
}

// play lets one side send bytes, then hang up. The code under test must neither crash nor wait for ever.
func play(data []byte, look func(net.Conn)) {
	a, b := net.Pipe()
	go func() {
		go func() { // take whatever we are sent
			buffer := make([]byte, 4096)
			for {
				if _, err := b.Read(buffer); err != nil {
					return
				}
			}
		}()
		b.SetDeadline(time.Now().Add(time.Second))
		b.Write(data)
		b.Close()
	}()
	look(a)
	a.Close()
}

func FuzzTLSAnswer(f *testing.F) {
	f.Add([]byte("\x16\x03\x03\x00\x2c\x02\x00\x00\x28\x03\x03aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00\xc0\x2f\x00"))
	f.Add([]byte("\x16\x03\x03\x00\x0a\x0b\x00\x00\x06\x00\x00\x03\x00\x00\x09"))
	f.Add([]byte("\x15\x03\x01\x00\x02\x02\x28"))
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, v := range []uint16{tls12, tls13} {
			play(data, func(c net.Conn) { ask(c, v, allSuites(), "", true) })
		}
	})
}

func FuzzSSHAnswer(f *testing.F) {
	f.Add([]byte("2.0-x\r\n\x00\x00\x00\x20\x04\x14aaaaaaaaaaaaaaaa\x00\x00\x00\x01a\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, data []byte) { play(data, func(c net.Conn) { ssh(c, "10.0.0.1", "22") }) })
}

func FuzzUpgrade(f *testing.F) {
	f.Add([]byte("220 x\r\n250 y\r\n220 go\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, how := range []string{"smtp", "imap", "pop3", "postgres"} {
			play(data, func(c net.Conn) { upgrade(c, how) })
		}
	})
}

func FuzzPublicKey(f *testing.F) {
	f.Add([]byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAA=="))
	f.Fuzz(func(t *testing.T, data []byte) { publicKey("h", "p", data, func(Item) {}) })
}
