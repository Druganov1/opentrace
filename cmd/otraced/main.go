// Command otraced is the OpenTrace capture engine and API daemon.
//
// M0: an explicit HTTP/HTTPS proxy backend that works on every platform. The
// transparent WinDivert backend (M1) plugs into the same engine.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"otrace/internal/api"
	"otrace/internal/ca"
	"otrace/internal/capture"
	"otrace/internal/driver"
	"otrace/internal/engine"
	"otrace/internal/procinfo"
	"otrace/internal/rules"
	"otrace/internal/store"
)

const version = "0.1.0"

func main() {
	var (
		listen        = flag.String("listen", "127.0.0.1:8123", "web UI / API listen address")
		proxyAddr     = flag.String("proxy", "127.0.0.1:8888", "proxy capture listen address")
		backendName   = flag.String("backend", "proxy", "capture backend: proxy | driver")
		redirectPorts = flag.String("redirect", "", "TCP ports to intercept with -backend driver (e.g. 443,80); empty = observe only")
		redirectPID   = flag.Uint("redirect-pid", 0, "only intercept this process id (0 = every process)")
		redirectTo    = flag.Uint("redirect-to", 8443, "loopback port the engine listens on for redirected flows")
		driverInfo    = flag.Bool("driverinfo", false, "print driver status (including redirect counters) and exit")
		installCA     = flag.Bool("install-ca", false, "install the root CA into the Windows trust store and exit")
		probe         = flag.Bool("probe", false, "open the capture driver, print status and observed flows, then exit")
		noProxy       = flag.Bool("no-proxy", false, "do not start the proxy capture backend")
		noMITM        = flag.Bool("no-mitm", false, "tunnel HTTPS without intercepting it")
		noCapture     = flag.Bool("no-capture", false, "start with capture disabled")
		dataDir       = flag.String("data-dir", defaultDataDir(), "directory for the CA and local state")
	)
	flag.Parse()

	if *probe {
		runProbe()
		return
	}

	if *driverInfo {
		dev, err := driver.Open()
		if err != nil {
			log.Fatalf("driverinfo: %v", err)
		}
		defer dev.Close()
		info, err := dev.Info()
		if err != nil {
			log.Fatalf("driverinfo: %v", err)
		}
		fmt.Printf("driver: version=0x%08x mode=%d flows=%d drops=%d\n",
			info.DriverVersion, info.Mode, info.FlowCount, info.QueueDrops)
		fmt.Printf("redirect: ports=%d ops=%d applied=%d failed=%d lastStatus=0x%08x failStage=%d\n",
			info.RedirectPorts, info.RedirectOps, info.RedirectApplied, info.RedirectFailed,
			info.RedirectLastStatus, info.RedirectFailStage)
		return
	}

	if *installCA {
		installRootCA(*dataDir)
		return
	}

	st := store.NewMemory()
	rs := rules.New()

	authority, err := ca.LoadOrCreate(*dataDir)
	if err != nil {
		log.Fatalf("otraced: CA init failed: %v", err)
	}

	eng := &engine.Engine{}
	eng.Init(st, rs, authority, !*noCapture)

	var backend capture.Backend
	switch *backendName {
	case "driver":
		ports, err := parsePorts(*redirectPorts)
		if err != nil {
			log.Fatalf("otraced: -redirect: %v", err)
		}
		d := capture.NewDriver(eng, len(ports) > 0, ports, uint32(*redirectPID), uint16(*redirectTo))
		if err := d.Start(); err != nil {
			log.Fatalf("otraced: driver backend: %v", err)
		}
		backend = d
	case "proxy":
		if !*noProxy {
			p := capture.NewProxy(eng, *proxyAddr, !*noMITM)
			if err := p.Start(); err != nil {
				log.Fatalf("otraced: proxy listen on %s failed: %v", *proxyAddr, err)
			}
			backend = p
		}
	default:
		log.Fatalf("otraced: unknown -backend %q (want proxy or driver)", *backendName)
	}

	describe := func() string {
		if backend == nil {
			return "none"
		}
		return backend.Description()
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.New(eng, describe).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	banner(*listen, describe(), *dataDir, filepath.Join(*dataDir, "otrace-ca.crt"), eng.Capturing())

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("otraced: http server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\notraced: shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	if backend != nil {
		_ = backend.Stop()
	}
	_ = st.Close()
}

func defaultDataDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	return filepath.Join(base, "OpenTrace")
}

// installRootCA makes the interception CA trusted by as many applications as
// possible: the Windows machine and user Root stores, and Node/Electron via
// NODE_EXTRA_CA_CERTS, because Node uses its own CA list rather than the
// Windows store (which is why a Node app reports UNABLE_TO_VERIFY_LEAF_SIGNATURE).
func installRootCA(dataDir string) {
	authority, err := ca.LoadOrCreate(dataDir)
	if err != nil {
		log.Fatalf("install-ca: %v", err)
	}

	// A stable, machine-wide path so apps and environment variables can keep
	// referencing it after this repository moves.
	dir := filepath.Join(os.Getenv("ProgramData"), "OpenTrace")
	if os.Getenv("ProgramData") == "" {
		dir = dataDir
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("install-ca: %v", err)
	}
	cert := filepath.Join(dir, "otrace-ca.crt")
	if err := os.WriteFile(cert, authority.CertPEM(), 0o644); err != nil {
		log.Fatalf("install-ca: %v", err)
	}
	fmt.Printf("root CA: CN=%s\ncertificate: %s\n", authority.Cert().Subject.CommonName, cert)

	// 1. Windows certificate store: SChannel apps (Edge, Chrome, .NET, curl…).
	for _, args := range [][]string{
		{"-addstore", "-f", "Root", cert},
		{"-user", "-addstore", "-f", "Root", cert},
	} {
		target := "machine"
		if args[0] == "-user" {
			target = "current user"
		}
		out, err := exec.Command("certutil", args...).CombinedOutput()
		if err == nil {
			fmt.Printf("installed into the %s Root store\n", target)
			if target == "machine" {
				break
			}
			continue
		}
		log.Printf("certutil (%s store): %v %s", target, err, strings.TrimSpace(string(out)))
	}

	// 2. Node.js / Electron: OpenSSL with its own CA list.
	const envKey = `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	out, err := exec.Command("reg", "add", envKey,
		"/v", "NODE_EXTRA_CA_CERTS", "/t", "REG_SZ", "/d", cert, "/f").CombinedOutput()
	if err != nil {
		log.Printf("could not set NODE_EXTRA_CA_CERTS: %v %s", err, strings.TrimSpace(string(out)))
	} else {
		fmt.Println("NODE_EXTRA_CA_CERTS set machine-wide for Node/Electron apps (restart them to pick it up)")
	}

	fmt.Println()
	fmt.Println("Apps with their own trust store still need this file imported:")
	fmt.Printf("  Firefox/NSS : certutil -A -n OpenTrace -t \"TCu\" -i \"%s\" -d sql:<profile>\n", cert)
	fmt.Printf("  Java/JRE    : keytool -importcert -trustcacerts -alias opentrace -file \"%s\" -keystore <jre>\\lib\\security\\cacerts\n", cert)
	fmt.Println("Restart applications after installing.")
}

// parsePorts turns "443,80" into []uint16.
func parsePorts(spec string) ([]uint16, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []uint16
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		out = append(out, uint16(n))
	}
	return out, nil
}

// runProbe opens the capture driver, reports its status and prints the flows it
// sees for a few seconds. It is the fastest way to confirm the driver is live
// after installing it, without starting the full engine.
func runProbe() {
	dev, err := driver.Open()
	if err != nil {
		log.Fatalf("probe: %v", err)
	}
	defer dev.Close()

	info, err := dev.Info()
	if err != nil {
		log.Fatalf("probe: driver info: %v", err)
	}
	fmt.Printf("driver: version 0x%08x  mode=%d  flows=%d  queueDrops=%d  redirectPorts=%d ops=%d applied=%d failed=%d\n",
		info.DriverVersion, info.Mode, info.FlowCount, info.QueueDrops,
		info.RedirectPorts, info.RedirectOps, info.RedirectApplied, info.RedirectFailed)
	if info.Mode != driver.ModeObserve {
		if err := dev.SetMode(driver.ModeObserve); err != nil {
			log.Printf("probe: set observe mode: %v", err)
		}
	}

	fmt.Println("probe: watching for flows for 5s (generate some traffic)…")
	deadline := time.Now().Add(5 * time.Second)
	seen := 0
	for time.Now().Before(deadline) {
		flows, err := dev.ReadFlows(256)
		if err != nil {
			log.Printf("probe: read: %v", err)
			time.Sleep(250 * time.Millisecond)
			continue
		}
		for _, f := range flows {
			seen++
			dir := "out"
			if f.Direction == 0 {
				dir = "in "
			}
			fmt.Printf("  %s pid=%-6d %-22s %-4s %s:%d -> %s:%d\n",
				dir, f.ProcessID, procinfo.NameOf(int(f.ProcessID)), f.ProtocolName(),
				f.LocalIP(), f.LocalPort, f.RemoteIP(), f.RemotePort)
		}
		time.Sleep(150 * time.Millisecond)
	}
	fmt.Printf("probe: %d flow record(s) observed\n", seen)
	if seen == 0 {
		fmt.Println("probe: no flows seen. Is the driver's WFP session active? (try opening a web page or ping)")
		os.Exit(2)
	}
}

func banner(listen, captureDesc, dataDir, caPath string, capturing bool) {
	fmt.Printf(`
  OpenTrace %s  -  open-source HTTP/HTTPS debugging proxy
  ------------------------------------------------------------------
  Web UI      : http://%s
  Capture     : %s
  Capturing   : %v
  Data dir    : %s
  Root CA     : %s

  Point an app at the proxy:   set the HTTP and HTTPS proxy to the address above.
  Trust the root CA to see HTTPS bodies:
      certutil -addstore -user Root "%s"      (Windows, current user)
    or import the file from the Web UI (GET /api/ca/cert).
  ------------------------------------------------------------------
`, version, listen, captureDesc, capturing, dataDir, caPath, caPath)
}
