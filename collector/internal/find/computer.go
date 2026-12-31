package find

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Computer looks at this computer: cryptographic libraries, certificates, public SSH host keys and a few settings.
// Folders come from the local file only.
func Computer(ctx context.Context, folders []string, out func(Item)) error {
	host, _ := os.Hostname()
	host = cut(host, 200)
	if host == "" {
		host = "this computer"
	}
	system(ctx, host, out)
	files := 0
	for _, folder := range folders {
		err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil || d.IsDir() || !d.Type().IsRegular() { // links are not followed
				return nil
			}
			if files++; files > 50000 {
				return fs.SkipAll
			}
			file(host, path, d, out)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

var endings = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true}

func file(host, path string, d fs.DirEntry, out func(Item)) {
	name := strings.ToLower(d.Name())
	info, err := d.Info()
	if err != nil || info.Size() > 1<<20 || info.Size() == 0 {
		return
	}
	setting := settings[name]
	if setting == nil && strings.HasSuffix(name, ".conf") {
		setting = webServer
	}
	if !endings[filepath.Ext(name)] && setting == nil {
		return
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return
	}
	defer clear(text)
	if setting != nil {
		directives(host, path, text, setting, out)
		return
	}
	if strings.HasSuffix(name, ".pub") {
		if strings.HasPrefix(name, "ssh_host_") {
			publicKey(host, path, text, out)
		}
		return
	}
	if c, err := x509.ParseCertificate(text); err == nil {
		out(Certificate(host, path, c))
		return
	}
	found := []*x509.Certificate{}
	for rest := text; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			// Only that a key is here and who may read it. The key itself is wiped from memory and never sent.
			clear(b.Bytes)
			_, protected := b.Headers["DEK-Info"]
			data := map[string]any{"path": cut(path, 300), "type": cut(b.Type, 40), "protected": protected || strings.HasPrefix(b.Type, "ENCRYPTED"), "readable_by_all": false}
			if runtime.GOOS != "windows" {
				data["readable_by_all"] = info.Mode().Perm()&0o004 != 0
			}
			out(Item{"key_file", host, cut(path, 300), data})
		} else if b.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				found = append(found, c)
			}
		}
	}
	if len(found) > 12 { // a list of trusted roots, not certificates of this computer
		return
	}
	for _, c := range found {
		out(Certificate(host, path, c))
	}
}

func publicKey(host, path string, text []byte, out func(Item)) {
	parts := strings.Fields(string(text))
	if len(parts) < 2 {
		return
	}
	blob, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return
	}
	bits, fields := 0, [][]byte{}
	for len(blob) >= 4 {
		n := binary.BigEndian.Uint32(blob)
		if uint64(len(blob)) < 4+uint64(n) {
			break
		}
		fields, blob = append(fields, blob[4:4+n]), blob[4+n:]
	}
	if parts[0] == "ssh-rsa" && len(fields) == 3 {
		n := bytes.TrimLeft(fields[2], "\x00")
		if bits = len(n) * 8; bits > 0 {
			for b := n[0]; b < 0x80; b <<= 1 {
				bits--
			}
		}
	}
	out(Item{"ssh_key", host, cut(path, 300), map[string]any{"path": cut(path, 300), "type": cut(parts[0], 60), "bits": bits}})
}

var settings = map[string]*regexp.Regexp{
	"sshd_config": regexp.MustCompile(`(?i)^\s*(Ciphers|KexAlgorithms|MACs|HostKeyAlgorithms)[\s=]+(.+)$`),
	"openssl.cnf": regexp.MustCompile(`(?i)^\s*(MinProtocol|MaxProtocol|CipherString|Groups)\s*=\s*(.+)$`),
}
var webServer = regexp.MustCompile(`(?i)^\s*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|SSLProtocol|SSLCipherSuite)\s+(.+?);?\s*$`)

func directives(host, path string, text []byte, what *regexp.Regexp, out func(Item)) {
	lines := bufio.NewScanner(bytes.NewReader(text))
	for n := 1; lines.Scan(); n++ {
		if m := what.FindStringSubmatch(lines.Text()); m != nil {
			value, _, _ := strings.Cut(m[2], "#")
			out(Item{"setting", host, cut(path, 300) + "#" + strings.ToLower(m[1]), map[string]any{"path": cut(path, 300), "line": n, "name": m[1], "value": cut(strings.TrimSpace(value), 500)}})
		}
	}
}

var crypto = regexp.MustCompile(`^(openssl|libssl[0-9.t]*|libcrypto[0-9]*|openssl-libs|openssl-fips-provider|openssh-(server|client|clients)|libgnutls[0-9t]*|gnutls|libgcrypt[0-9]*|libnss3|nss|libsodium[0-9]*|libmbedcrypto[0-9t]*|mbedtls|libwolfssl[0-9t]*|wolfssl|libbotan[-0-9]*|liboqs[-0-9a-z]*|(openjdk|java)-[0-9.]+-(openjdk|jre|jdk).*)$`)

func library(host, name, version string, out func(Item)) {
	name, _, _ = strings.Cut(name, ":")
	if crypto.MatchString(name) && version != "" {
		out(Item{"library", host, cut(name, 100), map[string]any{"name": cut(name, 100), "version": cut(version, 100)}})
	}
}
