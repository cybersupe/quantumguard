package find

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// Our own ClientHello. Go's TLS library refuses old protocols and ciphers, and we need to know if the server does too.

const (
	ssl30 = 0x0300
	tls10 = 0x0301
	tls11 = 0x0302
	tls12 = 0x0303
	tls13 = 0x0304
)

var versionNames = map[uint16]string{ssl30: "SSL 3.0", tls10: "TLS 1.0", tls11: "TLS 1.1", tls12: "TLS 1.2", tls13: "TLS 1.3"}

// Cipher suites by what is wrong with them. Asked for as a group, so a server is asked only a few questions.
var suites = map[string][]uint16{
	"none_or_anonymous":  {0x0001, 0x0002, 0x003b, 0xc006, 0xc010, 0xc001, 0xc00b, 0x0018, 0x001b, 0x0034, 0x003a, 0x006c, 0x006d, 0x00a6, 0x00a7, 0xc015, 0xc016, 0xc017, 0xc018, 0xc019},
	"export_or_des":      {0x0003, 0x0006, 0x0008, 0x000b, 0x000e, 0x0011, 0x0014, 0x0017, 0x0019, 0x0009, 0x0015, 0x000c, 0x000f, 0x0012, 0x001a, 0x0062, 0x0064},
	"rc4":                {0x0004, 0x0005, 0xc007, 0xc011, 0xc002, 0xc00c},
	"3des":               {0x000a, 0x0016, 0x0013, 0xc008, 0xc012, 0xc003, 0xc00d},
	"no_forward_secrecy": {0x0004, 0x0005, 0x000a, 0x002f, 0x0035, 0x003c, 0x003d, 0x009c, 0x009d, 0x0041, 0x0084, 0xc09c, 0xc09d},
	"cbc":                {0xc009, 0xc00a, 0xc013, 0xc014, 0xc023, 0xc024, 0xc027, 0xc028, 0x0033, 0x0039, 0x0067, 0x006b},
}
var good = []uint16{0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009e, 0x009f, 0xccaa}

func allSuites() []uint16 {
	all := append([]uint16{}, good...)
	for _, name := range []string{"cbc", "no_forward_secrecy", "3des", "rc4", "export_or_des", "none_or_anonymous"} {
		all = append(all, suites[name]...)
	}
	return all
}

func u16(v uint16) []byte                 { return []byte{byte(v >> 8), byte(v)} }
func block(b []byte) []byte               { return append(u16(uint16(len(b))), b...) }
func ext(kind uint16, body []byte) []byte { return append(u16(kind), block(body)...) }

func clientHello(version uint16, ciphers []uint16, name string) []byte {
	random := make([]byte, 64)
	rand.Read(random)
	list := []byte{}
	for _, c := range ciphers {
		list = append(list, u16(c)...)
	}
	legacy := version
	if version == tls13 {
		legacy = tls12
	}
	body := append(u16(legacy), random[:32]...)
	body = append(append(append(body, 32), random[32:]...), block(list)...)
	body = append(body, 1, 0)
	if version > ssl30 {
		exts := []byte{}
		if name != "" {
			exts = append(exts, ext(0, block(append([]byte{0}, block([]byte(name))...)))...)
		}
		exts = append(exts, ext(10, block([]byte{0, 29, 0, 23, 0, 24, 0, 25}))...)
		exts = append(exts, ext(11, []byte{1, 0})...)
		if version >= tls12 {
			exts = append(exts, ext(13, block([]byte{4, 3, 5, 3, 6, 3, 8, 7, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 3, 1, 2, 3, 2, 1, 1, 1, 4, 2, 2, 2}))...)
		}
		if version == tls13 {
			exts = append(exts, ext(43, append([]byte{2}, u16(tls13)...))...)
			exts = append(exts, ext(51, []byte{0, 0})...) // no key: the server answers with a retry request, which is enough
		}
		body = append(body, block(exts)...)
	}
	message := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	record := uint16(tls10)
	if version == ssl30 {
		record = ssl30
	}
	return append(append([]byte{22}, u16(record)...), block(message)...)
}

var errRefused = errors.New("refused")

type answer struct {
	version, cipher uint16
	chain           []*x509.Certificate
	unreadable      int
}

// ask sends one hello and reads the server's choice. errRefused means a clear no; any other error means no answer.
func ask(conn net.Conn, version uint16, ciphers []uint16, name string, wantChain bool) (*answer, error) {
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write(clientHello(version, ciphers, name)); err != nil {
		return nil, err
	}
	data, out := []byte{}, (*answer)(nil)
	for read := 0; read < 1<<17; {
		head := make([]byte, 5)
		if _, err := io.ReadFull(conn, head); err != nil {
			if out != nil {
				return out, nil
			}
			return nil, err
		}
		size := int(binary.BigEndian.Uint16(head[3:]))
		if head[1] != 3 || size == 0 || size > 1<<14+256 {
			return nil, errors.New("not TLS")
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			return nil, err
		}
		read += size
		if head[0] == 21 {
			if out != nil {
				return out, nil
			}
			return nil, errRefused
		}
		if head[0] != 22 {
			return nil, errors.New("not TLS")
		}
		data = append(data, body...)
		for len(data) >= 4 {
			n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
			if len(data) < 4+n {
				break
			}
			message := data[4 : 4+n]
			kind := data[0]
			data = data[4+n:]
			switch {
			case kind == 2 && out == nil:
				if len(message) < 38 || len(message) < 38+int(message[34]) {
					return nil, errors.New("not TLS")
				}
				at := 35 + int(message[34])
				out = &answer{version: binary.BigEndian.Uint16(message), cipher: binary.BigEndian.Uint16(message[at:])}
				if version == tls13 && hasTLS13(message[at+3:]) {
					out.version = tls13
				}
				if out.version != version { // an older version than asked for: not what we wanted to know
					return out, errRefused
				}
				if !wantChain || version == tls13 {
					return out, nil
				}
			case kind == 11 && out != nil:
				out.chain, out.unreadable = chain(message)
				return out, nil
			case kind == 14:
				return out, nil
			}
		}
	}
	return out, nil
}

func hasTLS13(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	for b = b[2:]; len(b) >= 4; {
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return false
		}
		if binary.BigEndian.Uint16(b) == 43 {
			return n == 2 && binary.BigEndian.Uint16(b[4:]) == tls13
		}
		b = b[4+n:]
	}
	return false
}

func chain(m []byte) (out []*x509.Certificate, bad int) {
	if len(m) < 3 {
		return nil, 1
	}
	for m = m[3:]; len(m) > 3 && len(out)+bad < 8; {
		n := int(m[0])<<16 | int(m[1])<<8 | int(m[2])
		if len(m) < 3+n {
			return out, bad + 1
		}
		if c, err := x509.ParseCertificate(m[3 : 3+n]); err == nil {
			out = append(out, c)
		} else {
			bad++
		}
		m = m[3+n:]
	}
	return out, bad
}
