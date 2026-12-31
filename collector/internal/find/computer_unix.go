//go:build !windows

package find

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Root is where the computer's files are. In a container the host is mounted read-only somewhere else.
var Root = ""

func system(ctx context.Context, host string, out func(Item)) {
	if f, err := os.Open(Root + "/var/lib/dpkg/status"); err == nil { // Debian, Ubuntu
		defer f.Close()
		lines, name, installed := bufio.NewScanner(f), "", false
		lines.Buffer(nil, 1<<20)
		for lines.Scan() {
			key, value, _ := strings.Cut(lines.Text(), ": ")
			switch key {
			case "Package":
				name, installed = value, false
			case "Status":
				installed = strings.HasSuffix(value, " installed")
			case "Version":
				if installed {
					library(host, name, value, out)
				}
			}
		}
	}
	if f, err := os.Open(Root + "/lib/apk/db/installed"); err == nil { // Alpine
		defer f.Close()
		lines, name := bufio.NewScanner(f), ""
		for lines.Scan() {
			if v, ok := strings.CutPrefix(lines.Text(), "P:"); ok {
				name = v
			} else if v, ok := strings.CutPrefix(lines.Text(), "V:"); ok {
				library(host, name, v, out)
			}
		}
	}
	if rpm, err := exec.LookPath("rpm"); err == nil && Root == "" { // Red Hat, SUSE
		limit, stop := context.WithTimeout(ctx, 60*time.Second)
		defer stop()
		text, _ := exec.CommandContext(limit, rpm, "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n").Output()
		for _, line := range strings.Split(string(text), "\n") {
			name, version, _ := strings.Cut(line, " ")
			library(host, name, version, out)
		}
	}
}

func Folders() []string {
	return []string{Root + "/etc/ssl", Root + "/etc/pki/tls", Root + "/etc/ssh", Root + "/etc/nginx", Root + "/etc/apache2", Root + "/etc/httpd", Root + "/etc/letsencrypt/archive", Root + "/etc/haproxy"}
}
