// Package collector implements starfort's low-privilege host inventory collector.
// It parses /proc/net/{tcp,tcp6,udp,udp6} natively in Go without spawning external
// shells and queries installed packages and active systemd services via fixed-argv
// read-only commands.
package collector

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

const (
	// Linux kernel socket state codes in /proc/net/{tcp,udp}*
	tcpStateListen = "0A" // TCP_LISTEN
	udpStateBound  = "07" // TCP_CLOSE (bound, unconnected UDP socket in /proc/net/udp*)
)

var hostLittleEndian = detectLittleEndian()

func detectLittleEndian() bool {
	var x uint16 = 0x0102
	b := *(*[2]byte)(unsafe.Pointer(&x))
	return b[0] == 0x02
}

// ParseProcNetSockets parses the contents of a Linux /proc/net/{tcp,tcp6,udp,udp6}
// table assuming the current host's native endianness.
func ParseProcNetSockets(r io.Reader, proto protocol.TransportProtocol, isIPv6 bool) ([]protocol.ListeningSocket, error) {
	return ParseProcNetSocketsEndian(r, proto, isIPv6, hostLittleEndian)
}

// ParseProcNetSocketsEndian parses a Linux /proc/net/{tcp,tcp6,udp,udp6} table
// using the specified kernel word endianness (littleEndian=true on x86_64/arm64)
// and returns all listening/bound sockets sorted deterministically.
func ParseProcNetSocketsEndian(
	r io.Reader,
	proto protocol.TransportProtocol,
	isIPv6 bool,
	littleEndian bool,
) ([]protocol.ListeningSocket, error) {
	entries, err := parseProcNetEntries(r, proto, isIPv6, littleEndian)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.ListeningSocket, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.socket)
	}
	return out, nil
}

type procSocketEntry struct {
	socket protocol.ListeningSocket
	inode  uint64
}

func parseProcNetEntries(
	r io.Reader,
	proto protocol.TransportProtocol,
	isIPv6 bool,
	littleEndian bool,
) ([]procSocketEntry, error) {
	if !proto.IsValid() {
		return nil, fmt.Errorf("%w: %q", protocol.ErrInvalidProtocol, proto)
	}

	scanner := bufio.NewScanner(r)
	lineNum := 0
	var out []procSocketEntry

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Skip header row ("sl  local_address rem_address ...")
		if lineNum == 1 && strings.HasPrefix(line, "sl") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, fmt.Errorf("collector: malformed /proc/net row at line %d", lineNum)
		}

		localHex := fields[1]
		remHex := fields[2]
		stateHex := strings.ToUpper(fields[3])

		localAddr, localPort, err := parseProcAddrPort(localHex, isIPv6, littleEndian)
		if err != nil {
			return nil, fmt.Errorf("collector: line %d local_address: %w", lineNum, err)
		}
		if localPort == 0 {
			continue
		}

		switch proto {
		case protocol.ProtocolTCP:
			if stateHex != tcpStateListen {
				continue
			}
		case protocol.ProtocolUDP:
			// Only include unconnected bound UDP listeners (state 07 and remote port 0000).
			_, remPort, err := parseProcAddrPort(remHex, isIPv6, littleEndian)
			if err != nil {
				return nil, fmt.Errorf("collector: line %d rem_address: %w", lineNum, err)
			}
			if stateHex != udpStateBound || remPort != 0 {
				continue
			}
		}

		inode, _ := strconv.ParseUint(fields[9], 10, 64)
		out = append(out, procSocketEntry{
			socket: protocol.ListeningSocket{
				Protocol:     proto,
				LocalAddress: localAddr.String(),
				Port:         localPort,
			},
			inode: inode,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("collector: scan /proc/net: %w", err)
	}

	slices.SortFunc(out, func(a, b procSocketEntry) int {
		if c := strings.Compare(string(a.socket.Protocol), string(b.socket.Protocol)); c != 0 {
			return c
		}
		if a.socket.Port != b.socket.Port {
			return int(a.socket.Port) - int(b.socket.Port)
		}
		return strings.Compare(a.socket.LocalAddress, b.socket.LocalAddress)
	})
	return out, nil
}

func parseProcAddrPort(token string, isIPv6 bool, littleEndian bool) (netip.Addr, uint16, error) {
	ipHex, portHex, ok := strings.Cut(token, ":")
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("missing ':' separator in %q", token)
	}

	port64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("invalid hex port %q: %w", portHex, err)
	}

	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("invalid hex IP %q: %w", ipHex, err)
	}

	if !isIPv6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, fmt.Errorf("expected 4-byte IPv4 hex, got %d bytes", len(raw))
		}
		var b [4]byte
		if littleEndian {
			// Kernel prints IPv4 __be32 via %08X in host byte order.
			u := binary.BigEndian.Uint32(raw)
			binary.LittleEndian.PutUint32(b[:], u)
		} else {
			copy(b[:], raw)
		}
		return netip.AddrFrom4(b), uint16(port64), nil
	}

	if len(raw) != 16 {
		return netip.Addr{}, 0, fmt.Errorf("expected 16-byte IPv6 hex, got %d bytes", len(raw))
	}
	var b [16]byte
	if littleEndian {
		// Kernel prints each of the four s6_addr32[i] words via %08X in host byte order.
		for word := 0; word < 4; word++ {
			off := word * 4
			u := binary.BigEndian.Uint32(raw[off : off+4])
			binary.LittleEndian.PutUint32(b[off:off+4], u)
		}
	} else {
		copy(b[:], raw)
	}
	return netip.AddrFrom16(b), uint16(port64), nil
}

type procOwner struct {
	pid  int
	name string
}

// resolveInodeProcesses performs best-effort unprivileged lookup of socket inodes
// under <procRoot>/<pid>/fd -> "socket:[<inode>]" and reads <procRoot>/<pid>/comm.
// Permission errors on other users' /proc/<pid>/fd directories are silently ignored.
func resolveInodeProcesses(procRoot string, targetInodes map[uint64]struct{}) map[uint64]procOwner {
	owners := make(map[uint64]procOwner)
	if len(targetInodes) == 0 {
		return owners
	}

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return owners
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(procRoot, entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var procName string
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			inode, ok := parseSocketLinkInode(target)
			if !ok {
				continue
			}
			if _, wanted := targetInodes[inode]; !wanted {
				continue
			}
			if _, already := owners[inode]; already {
				continue
			}
			if procName == "" {
				commBytes, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "comm"))
				if err == nil {
					procName = strings.TrimSpace(string(commBytes))
				}
			}
			owners[inode] = procOwner{pid: pid, name: procName}
		}
	}
	return owners
}

func parseSocketLinkInode(link string) (uint64, bool) {
	const prefix = "socket:["
	if !strings.HasPrefix(link, prefix) || !strings.HasSuffix(link, "]") {
		return 0, false
	}
	numStr := link[len(prefix) : len(link)-1]
	inode, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil || inode == 0 {
		return 0, false
	}
	return inode, true
}
