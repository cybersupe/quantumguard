package find

import (
	"context"
	"crypto/x509"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

func text(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func read(path, name string) (kind uint32, data []byte) {
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, text(path), 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &key) != nil {
		return 0, nil
	}
	defer syscall.RegCloseKey(key)
	size := uint32(1024)
	data = make([]byte, size)
	if syscall.RegQueryValueEx(key, text(name), nil, &kind, &data[0], &size) != nil {
		return 0, nil
	}
	return kind, data[:size]
}

func system(ctx context.Context, host string, out func(Item)) {
	// Windows itself: its version decides which TLS versions and algorithms exist at all
	if kind, b := read(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "CurrentBuildNumber"); kind == syscall.REG_SZ && len(b) > 2 {
		wide := unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2)
		out(Item{"library", host, "Windows Schannel", map[string]any{"name": "Windows Schannel", "version": "build " + cut(syscall.UTF16ToString(wide), 40)}})
	}
	base := `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`
	for _, protocol := range []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		for _, side := range []string{"Server", "Client"} {
			if kind, b := read(base+protocol+`\`+side, "Enabled"); kind == syscall.REG_DWORD && len(b) == 4 {
				value := "off"
				if b[0]|b[1]|b[2]|b[3] != 0 {
					value = "on"
				}
				path := `HKLM\` + base + protocol + `\` + side
				out(Item{"setting", host, path, map[string]any{"path": path, "line": 0, "name": "Schannel " + protocol + " " + side, "value": value}})
			}
		}
	}
	// Certificates of the computer. Certificates only: private keys are never opened
	for _, name := range []string{"MY", "WebHosting"} {
		const systemStore, localMachine, readOnly, mustExist = 10, 0x20000, 0x8000, 0x4000
		store, err := syscall.CertOpenStore(systemStore, 0, 0, localMachine|readOnly|mustExist, uintptr(unsafe.Pointer(text(name))))
		if err != nil {
			continue
		}
		var c *syscall.CertContext
		for ctx.Err() == nil {
			if c, err = syscall.CertEnumCertificatesInStore(store, c); err != nil || c == nil {
				break
			}
			raw := append([]byte{}, unsafe.Slice(c.EncodedCert, c.Length)...)
			if found, err := x509.ParseCertificate(raw); err == nil {
				out(Certificate(host, `LocalMachine\`+name, found))
			}
		}
		syscall.CertCloseStore(store, 0)
	}
}

func Folders() []string {
	folders := []string{}
	for _, f := range []string{`\ssh`} {
		if base := os.Getenv("ProgramData"); base != "" {
			folders = append(folders, strings.TrimRight(base, `\`)+f)
		}
	}
	return folders
}

var Root = ""
