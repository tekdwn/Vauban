// Command starfort runs the internal Vauban defensive agent responsible for
// read-only asset/port inventory and execution of cryptographically signed,
// allowlisted defensive actions over outbound TLS 1.3 mTLS.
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

	"github.com/tekdwn/Vauban/internal/starfort/agent"
	"github.com/tekdwn/Vauban/internal/starfort/config"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "starfort error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "enroll" {
		return runEnroll(args[1:], stdout, stderr)
	}

	fs := flag.NewFlagSet("starfort", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "/etc/vauban/starfort.json", "Path to read-only starfort JSON configuration file")
	readOnly := fs.Bool("read-only", true, "Run in read-only inventory mode and reject all remediation tasks (default true)")
	once := fs.Bool("once", false, "Run a single inventory/poll cycle and exit")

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

	ag, err := agent.New(cfg, *readOnly, agent.Options{LogOut: stdout})
	if err != nil {
		return err
	}

	mode := "READ-ONLY (remediation tasks will be rejected)"
	if !*readOnly {
		mode = "REMEDIATION-ENABLED (offline Ed25519 + local allowlist enforced)"
	}
	fmt.Fprintf(stdout, "starfort starting: agent_id=%s server=%s mode=%s\n", ag.AgentID(), cfg.ServerURL, mode)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *once {
		return ag.PollOnce(ctx)
	}
	return ag.Run(ctx)
}
