package coverage

import (
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/swayam5342/whouses/procinfo"
	"github.com/swayam5342/whouses/tlsprobe"
)

// Socket is an outbound TCP connection and the processes that have it open.
type Socket struct {
	Local   uint16
	Remote  netip.AddrPort
	Holders []tlsprobe.Origin
}

// Existing lists the outbound connections of every process under proc except
// self. A connection to a port this host listens on was accepted, not opened.
func Existing(proc string, self int) ([]Socket, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	tables := map[string]map[string]Socket{} // by network namespace, then inode
	found := map[string]*Socket{}
	var order []string
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		dir := filepath.Join(proc, e.Name())
		// What can't be read has exited or, like kernel threads, has no sockets. A
		// process that denies access is already reported by the holder scan.
		fds, _ := os.ReadDir(filepath.Join(dir, "fd"))
		var inodes []string
		for _, fd := range fds {
			link, _ := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if inode, ok := strings.CutPrefix(link, "socket:["); ok {
				inodes = append(inodes, strings.TrimSuffix(inode, "]"))
			}
		}
		if len(inodes) == 0 {
			continue
		}
		ns, err := os.Readlink(filepath.Join(dir, "ns", "net"))
		if err != nil {
			ns = e.Name()
		}
		if tables[ns] == nil {
			tables[ns] = outbound(filepath.Join(dir, "net"))
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			continue
		}
		p, err := procinfo.Read(root, pid)
		root.Close()
		if err != nil {
			continue
		}
		slices.Sort(inodes)
		for _, inode := range slices.Compact(inodes) {
			s, ok := tables[ns][inode]
			if !ok {
				continue
			}
			if found[inode] == nil {
				found[inode] = &s
				order = append(order, inode)
			}
			found[inode].Holders = append(found[inode].Holders, tlsprobe.Origin{PID: uint32(pid), Start: p.Start})
		}
	}
	var out []Socket
	for _, inode := range order {
		out = append(out, *found[inode])
	}
	return out, nil
}

// outbound reads the tables in a /proc/<pid>/net directory.
func outbound(dir string) map[string]Socket {
	sockets, listening := map[string]Socket{}, map[uint16]bool{}
	for _, name := range []string{"tcp", "tcp6"} {
		b, _ := os.ReadFile(filepath.Join(dir, name)) // tcp6 is missing without IPv6
		for line := range strings.Lines(string(b)) {
			f := strings.Fields(line)
			if len(f) < 10 {
				continue
			}
			local, ok1 := parseAddr(f[1])
			remote, ok2 := parseAddr(f[2])
			if !ok1 || !ok2 {
				continue
			}
			switch f[3] {
			case "0A": // listening
				listening[local.Port()] = true
			case "01", "02", "08": // established, connecting, closed only by the other side
				if !remote.Addr().IsLoopback() {
					sockets[f[9]] = Socket{Local: local.Port(), Remote: remote}
				}
			}
		}
	}
	for inode, s := range sockets {
		if listening[s.Local] {
			delete(sockets, inode)
		}
	}
	return sockets
}

// parseAddr reads "0100007F:01BB". The address is in 32-bit words, each printed
// as a little-endian number.
func parseAddr(s string) (netip.AddrPort, bool) {
	ip, port, _ := strings.Cut(s, ":")
	b, err1 := hex.DecodeString(ip)
	n, err2 := strconv.ParseUint(port, 16, 16)
	if err1 != nil || err2 != nil || len(b)%4 != 0 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	addr, ok := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(addr.Unmap(), uint16(n)), ok
}
