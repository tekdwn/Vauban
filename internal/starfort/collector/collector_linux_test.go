//go:build linux

package collector

import (
	"context"
	"net"
	"testing"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

// TestLiveLinuxProcNetSocketCollection validates native /proc/net/tcp parsing and
// unprivileged /proc/<pid>/fd inode->process resolution against a real Linux kernel.
func TestLiveLinuxProcNetSocketCollection(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp4: %v", err)
	}
	defer ln.Close()

	boundPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	coll := New(Options{
		HostnameFn: func() (string, error) { return "ci-linux.vauban.local", nil },
	})
	inv, err := coll.Collect(context.Background(), "starfort-ci-linux")
	if err != nil {
		t.Fatalf("Collect() against live /proc failed: %v", err)
	}

	var matched *protocol.ListeningSocket
	for i := range inv.ListeningSockets {
		s := &inv.ListeningSockets[i]
		if s.Protocol == protocol.ProtocolTCP && s.LocalAddress == "127.0.0.1" && s.Port == boundPort {
			matched = s
			break
		}
	}
	if matched == nil {
		t.Fatalf("expected live /proc/net/tcp inventory to include 127.0.0.1:%d, got: %+v", boundPort, inv.ListeningSockets)
	}
	if matched.PID <= 0 || matched.ProcessName == "" {
		t.Fatalf("expected unprivileged own-process PID/ProcessName resolution for 127.0.0.1:%d, got: %+v", boundPort, *matched)
	}
}
