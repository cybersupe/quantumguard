// QuantumGuard Enterprise Collector. It finds cryptography inside a private network and reports it.
//
//	quantumguard-collector init                    write a settings file that allows nothing yet
//	quantumguard-collector enroll CODE             connect to your organization with a one-time code
//	quantumguard-collector run                     wait for scans and do them
//	quantumguard-collector preview network|computer|aws|azure|gcp   show what would be sent, and send nothing
//	quantumguard-collector stop | resume           emergency stop on this computer
//	quantumguard-collector status | version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"quantumguard/collector/internal/find"
	"quantumguard/collector/internal/link"
)

var Version = "1.0.0-pilot"

// Settings are the customer's. The service can never change them.
type Settings struct {
	API            string   `json:"api"`
	CAFile         string   `json:"ca_file"`
	AllowNetworks  []string `json:"allow_networks"`
	DenyNetworks   []string `json:"deny_networks"`
	AllowComputer  bool     `json:"allow_computer"`
	Folders        []string `json:"folders"`
	AllowClouds    []string `json:"allow_clouds"`
	AWSRegions     []string `json:"aws_regions"`
	MaxConnections int      `json:"max_connections"`
	MaxPerSecond   int      `json:"max_per_second"`
	MaxMemoryMB    int      `json:"max_memory_mb"`
	MaxCPUs        int      `json:"max_cpus"`
	RecordFile     string   `json:"record_file"`
}

var start = Settings{API: "", AllowNetworks: []string{}, DenyNetworks: []string{}, AllowComputer: false, Folders: find.Folders(), AllowClouds: []string{}, AWSRegions: []string{}, MaxConnections: 32, MaxPerSecond: 100, MaxMemoryMB: 128, MaxCPUs: 1}

func folder() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "QuantumGuard")
	}
	return "/etc/quantumguard"
}

func load(path string) (Settings, *find.Scope, error) {
	s := start
	text, err := os.ReadFile(path)
	if err != nil {
		return s, nil, fmt.Errorf("%w. Run init first", err)
	}
	read := json.NewDecoder(strings.NewReader(string(text)))
	read.DisallowUnknownFields() // a mistyped limit must not be ignored
	if err := read.Decode(&s); err != nil {
		return s, nil, fmt.Errorf("%s: %w", path, err)
	}
	s.API = strings.TrimRight(s.API, "/")
	scope := &find.Scope{}
	if scope.Allow, err = find.Prefixes(s.AllowNetworks); err != nil {
		return s, nil, err
	}
	if scope.Deny, err = find.Prefixes(s.DenyNetworks); err != nil {
		return s, nil, err
	}
	s.MaxConnections, s.MaxPerSecond = min(max(s.MaxConnections, 1), 256), min(max(s.MaxPerSecond, 1), 1000)
	s.MaxCPUs, s.MaxMemoryMB = min(max(s.MaxCPUs, 1), runtime.NumCPU()), max(s.MaxMemoryMB, 32)
	runtime.GOMAXPROCS(s.MaxCPUs)
	debug.SetMemoryLimit(int64(s.MaxMemoryMB) << 20)
	return s, scope, nil
}

type job struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Networks    []string `json:"networks"`
	Ports       []int    `json:"ports"`
	Provider    string   `json:"provider"`
	Connections int      `json:"connections"`
	PerSecond   int      `json:"per_second"`
}

func (j job) do(ctx context.Context, s Settings, scope *find.Scope, out func(find.Item), progress func(int, int)) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the scan ended with an internal error: %v", r)
		}
	}()
	switch j.Kind {
	case "network":
		networks, err := find.Prefixes(j.Networks)
		if err != nil {
			return err
		}
		limits := find.Limits{Connections: s.MaxConnections, PerSecond: s.MaxPerSecond}
		if j.Connections > 0 {
			limits.Connections = min(limits.Connections, j.Connections)
		}
		if j.PerSecond > 0 {
			limits.PerSecond = min(limits.PerSecond, j.PerSecond)
		}
		ports := slices.DeleteFunc(slices.Clone(j.Ports), func(p int) bool { return p < 1 || p > 65535 })
		if len(ports) == 0 {
			ports = find.Ports
		}
		if len(ports) > 50 {
			return errors.New("more than 50 ports in one job")
		}
		return (&find.Net{Scope: scope, Limits: limits}).Scan(ctx, networks, ports, out, progress)
	case "computer":
		if !s.AllowComputer {
			return errors.New("allow_computer is off in the local settings")
		}
		return find.Computer(ctx, s.Folders, out)
	case "cloud":
		if !slices.Contains(s.AllowClouds, j.Provider) {
			return fmt.Errorf("%s is not in allow_clouds in the local settings", j.Provider)
		}
		return find.Cloud(ctx, j.Provider, s.AWSRegions, out)
	}
	return errors.New("unknown kind of job")
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	home := flag.String("dir", folder(), "folder for settings and identity")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: quantumguard-collector [-dir folder] init | enroll CODE | run | preview network|computer|aws|azure|gcp | stop | resume | status | version")
	}
	flag.Parse()
	path, stopFile := filepath.Join(*home, "collector.json"), filepath.Join(*home, "STOP")
	die := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
	}
	switch command := flag.Arg(0); command {
	case "version":
		fmt.Println(Version, runtime.GOOS+"/"+runtime.GOARCH)
	case "init":
		die(os.MkdirAll(*home, 0o750))
		text, _ := json.MarshalIndent(start, "", "  ")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		die(err)
		_, err = f.Write(append(text, '\n'))
		die(errors.Join(err, f.Close()))
		fmt.Println("Wrote", path, "\nIt allows nothing yet. Set api, and the networks that may be scanned.")
	case "stop":
		die(os.WriteFile(stopFile, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644))
		fmt.Println("Stopped. Scans end within a second and none starts until you run resume.")
	case "resume":
		if err := os.Remove(stopFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			die(err)
		}
		fmt.Println("Resumed.")
	case "status":
		s, scope, err := load(path)
		die(err)
		me, err := link.Load(*home)
		if err != nil {
			fmt.Println("Not enrolled")
		} else {
			fmt.Println("Enrolled as", me.ID, "until", me.Expires().Format(time.DateOnly), "(renews by itself)")
		}
		fmt.Println("Service:", s.API, "\nMay scan networks:", scope.Allow, "but not", scope.Deny, "\nMay look at this computer:", s.AllowComputer, "\nClouds:", s.AllowClouds)
		if _, err := os.Stat(stopFile); err == nil {
			fmt.Println("STOPPED on this computer")
		}
	case "enroll":
		s, _, err := load(path)
		die(err)
		if _, err := link.Load(*home); err == nil {
			die(errors.New("already enrolled. To start over, revoke this collector on the website and delete identity.json"))
		}
		key, csr, err := link.NewKey()
		die(err)
		var got struct{ ID, Certificate, Name string }
		host, _ := os.Hostname()
		client := &link.Client{Base: s.API, CAFile: s.CAFile}
		die(client.Post(context.Background(), "/collector/enroll", map[string]string{"code": flag.Arg(1), "csr": csr, "host": host, "platform": runtime.GOOS + "/" + runtime.GOARCH, "version": Version}, &got))
		die((&link.Identity{ID: got.ID, Key: key, Cert: []byte(got.Certificate)}).Save(*home))
		fmt.Println("Enrolled as", got.Name)
	case "preview":
		s, scope, err := load(path)
		die(err)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		j := job{Kind: flag.Arg(1), Networks: s.AllowNetworks}
		if slices.Contains([]string{"aws", "azure", "gcp"}, j.Kind) {
			j.Kind, j.Provider = "cloud", j.Kind
		}
		var one sync.Mutex
		write := json.NewEncoder(os.Stdout)
		die(j.do(ctx, s, scope, func(i find.Item) { one.Lock(); defer one.Unlock(); write.Encode(i) }, func(int, int) {}))
	case "run":
		s, scope, err := load(path)
		die(err)
		me, err := link.Load(*home)
		if err != nil {
			die(fmt.Errorf("not enrolled yet: %w", err))
		}
		client := &link.Client{Base: s.API, CAFile: s.CAFile, Me: me}
		if s.RecordFile != "" {
			f, err := os.OpenFile(s.RecordFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			die(err)
			defer f.Close()
			client.Record = f
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := work(ctx, client, s, scope, *home, stopFile); errors.Is(err, link.ErrRevoked) {
			os.Remove(filepath.Join(*home, "identity.json"))
			log.Println("This collector was revoked. Its key was deleted. It will not start again until it is enrolled.")
			os.Exit(3)
		} else {
			die(err)
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
}

type report struct {
	Version  string   `json:"version"`
	Platform string   `json:"platform"`
	Host     string   `json:"host"`
	Stopped  bool     `json:"stopped"` // by someone on this computer
	Job      string   `json:"job"`
	Done     int      `json:"done"`
	Total    int      `json:"total"`
	Networks []string `json:"networks"` // what the local settings allow, so that the website can show it
	Computer bool     `json:"computer"`
	Clouds   []string `json:"clouds"`
}
type orders struct {
	Stop   bool `json:"stop"`
	Job    *job `json:"job"`
	Cancel bool `json:"cancel"`
	Wait   int  `json:"wait"`
	Renew  bool `json:"renew"`
}

// work asks for orders, does one job at a time, and keeps asking while it works so that a stop arrives quickly.
func work(ctx context.Context, client *link.Client, s Settings, scope *find.Scope, home, stopFile string) error {
	host, _ := os.Hostname()
	var one sync.Mutex // the client signs one request at a time
	post := func(path string, in, out any) error {
		one.Lock()
		defer one.Unlock()
		return client.Post(ctx, path, in, out)
	}
	var running *task
	pause := time.Second
	log.Println("Collector", Version, "for", s.API, "may scan", s.AllowNetworks)
	for {
		_, err := os.Stat(stopFile)
		stopped := err == nil
		say := report{Version: Version, Platform: runtime.GOOS + "/" + runtime.GOARCH, Host: host, Stopped: stopped, Networks: s.AllowNetworks, Computer: s.AllowComputer, Clouds: s.AllowClouds}
		if running != nil {
			say.Job = running.job.ID
			running.mu.Lock()
			say.Done, say.Total = running.done, running.total
			running.mu.Unlock()
			if stopped {
				running.cancel()
			}
		}
		var told orders
		err = post("/collector/poll", say, &told)
		switch {
		case ctx.Err() != nil:
			if running != nil {
				running.cancel()
				<-running.finished
			}
			return nil
		case errors.Is(err, link.ErrRevoked):
			if running != nil {
				running.cancel()
				<-running.finished
			}
			return err
		case err != nil:
			log.Println("No contact:", err)
			pause = min(pause*2, 5*time.Minute)
		default:
			pause = time.Duration(min(max(told.Wait, 1), 300)) * time.Second
			if running != nil && (told.Stop || told.Cancel) {
				log.Println("Stop received")
				running.cancel()
			}
			if told.Renew {
				if err := renew(post, client, home); err != nil {
					log.Println("Certificate not renewed:", err)
				}
			}
			if told.Job != nil && running == nil && !stopped && !told.Stop {
				running = begin(ctx, *told.Job, s, scope, post)
			}
		}
		var finished chan struct{}
		if running != nil {
			finished = running.finished
			pause = min(pause, 3*time.Second)
		}
		// Look for the local stop file every half second, also while waiting
		until := time.After(pause)
	waiting:
		for {
			select {
			case <-ctx.Done():
				break waiting
			case <-finished:
				running, pause = nil, time.Second
				break waiting
			case <-until:
				break waiting
			case <-time.After(500 * time.Millisecond):
				if _, err := os.Stat(stopFile); err == nil && running != nil {
					running.cancel()
				}
			}
		}
	}
}

func renew(post func(string, any, any) error, client *link.Client, home string) error {
	key, csr, err := link.NewKey()
	if err != nil {
		return err
	}
	var got struct{ Certificate string }
	if err := post("/collector/renew", map[string]string{"csr": csr}, &got); err != nil {
		return err
	}
	me := &link.Identity{ID: client.Me.ID, Key: key, Cert: []byte(got.Certificate)}
	if err := me.Save(home); err != nil {
		return err
	}
	client.Use(me)
	log.Println("Certificate renewed")
	return nil
}

type task struct {
	job         job
	cancel      context.CancelFunc
	finished    chan struct{}
	mu          sync.Mutex
	done, total int
}

type results struct {
	Job   string      `json:"job"`
	Items []find.Item `json:"items"`
	End   string      `json:"end"` // "", done, failed or stopped
	Error string      `json:"error"`
}

func begin(parent context.Context, j job, s Settings, scope *find.Scope, post func(string, any, any) error) *task {
	ctx, cancel := context.WithTimeout(parent, 6*time.Hour)
	t := &task{job: j, cancel: cancel, finished: make(chan struct{})}
	log.Println("Job", j.ID, j.Kind, j.Networks, j.Provider)
	go func() {
		defer close(t.finished)
		defer cancel()
		items, sent := make(chan find.Item, 100), make(chan error, 1)
		go func() { // sends in small parts, so memory stays small
			part, count := []find.Item{}, 0
			var problem error
			flush := func() {
				if len(part) > 0 && problem == nil {
					for try := 0; ; try++ {
						if problem = post("/collector/results", results{Job: j.ID, Items: part}, &struct{}{}); problem == nil || try == 4 || parent.Err() != nil || errors.Is(problem, link.ErrRevoked) {
							break
						}
						time.Sleep(time.Duration(1<<try) * time.Second)
					}
					if problem != nil {
						cancel()
					}
				}
				part = part[:0]
			}
			every := time.NewTicker(5 * time.Second)
			defer every.Stop()
			for {
				select {
				case i, ok := <-items:
					if !ok {
						flush()
						sent <- problem
						return
					}
					if count++; count > 20000 {
						continue
					}
					if part = append(part, i); len(part) == 100 {
						flush()
					}
				case <-every.C:
					flush()
				}
			}
		}()
		err := j.do(ctx, s, scope, func(i find.Item) { items <- i }, func(done, total int) { t.mu.Lock(); t.done, t.total = max(t.done, done), total; t.mu.Unlock() })
		close(items)
		if problem := <-sent; problem != nil {
			err = fmt.Errorf("results could not be sent: %w", problem)
		}
		end := results{Job: j.ID, Items: []find.Item{}, End: "done"}
		if errors.Is(ctx.Err(), context.Canceled) && err != nil {
			end.End, err = "stopped", nil
		} else if err != nil {
			end.End, end.Error = "failed", err.Error()
			if r := []rune(end.Error); len(r) > 500 {
				end.Error = string(r[:500])
			}
		}
		log.Println("Job", j.ID, end.End, end.Error)
		for try := 0; try < 4 && post("/collector/results", end, &struct{}{}) != nil && parent.Err() == nil; try++ {
			time.Sleep(time.Duration(1<<try) * time.Second)
		}
	}()
	return t
}
