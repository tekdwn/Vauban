// Command sapper runs the external Vauban perimeter auditing agent responsible
// for locally scoped, DNS-TXT ownership-verified, rate-limited, non-destructive
// TCP reachability, TLS, and HTTP security header audits over outbound mTLS.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/tekdwn/Vauban/internal/sapper/config"
	"github.com/tekdwn/Vauban/internal/sapper/worker"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "sapper error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "enroll" {
		return runEnroll(args[1:], stdout, stderr)
	}

	fs := flag.NewFlagSet("sapper", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "/etc/vauban/sapper.json", "Path to read-only sapper JSON configuration file")
	once := fs.Bool("once", false, "Run a single job polling and auditing cycle and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}

	w, err := worker.New(cfg, worker.Options{LogOut: stdout})
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "sapper starting: agent_id=%s server=%s allowed_targets=%d rps=%.1f concurrency=%d\n",
		w.AgentID(), cfg.ServerURL, len(cfg.AllowedTargets), cfg.RPS(), cfg.Concurrency())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		return w.PollOnce(ctx)
	}
	return w.Run(ctx)
}
