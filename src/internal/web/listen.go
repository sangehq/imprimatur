package web

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
)

// DefaultPort is where the web UI listens unless --port pins another: one
// fixed port per sange project, so none collide (authama 7822, sange 7821;
// owner decision 2026-11-25).
const DefaultPort = 7823

// DefaultPortAttempts is what impr serve passes as Listen's attempts. Listen
// no longer counts ports with it: any value of 1 or more takes the OS-picked
// fallback.
const DefaultPortAttempts = 20

// ListenFunc is net.Listen's signature, so the fallback is tested without
// binding a socket.
type ListenFunc func(network, address string) (net.Listener, error)

// Listen binds host:port. Unpinned, a taken port moves straight to a port the
// OS picks, and the caller prints the address actually bound. It does not try
// the ports above: the sange-family tools have fixed ports side by side
// (sange 7821, authama 7822, imprimatur 7823), and the OS picks from its
// ephemeral range (49152 and up on macOS and Windows, 32768 and up on Linux),
// which holds none of them. Pinned (--port), a taken port is an error,
// because serving elsewhere would leave whatever was pointed at that port
// talking to something else. Any error but "address in use" stops at once.
// attempts < 1 means one try with no fallback; any other value allows it.
func Listen(listen ListenFunc, host string, port int, pinned bool, attempts int) (net.Listener, error) {
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		return ln, nil
	}
	if !IsAddrInUse(err) {
		return nil, err
	}
	if pinned {
		return nil, fmt.Errorf("port %d is already in use; pick another with --port, or leave --port out to take a free one: %w", port, err)
	}
	if port == 0 || attempts < 1 {
		return nil, fmt.Errorf("port %d is in use: %w", port, err)
	}
	if ln, anyErr := listen("tcp", net.JoinHostPort(host, "0")); anyErr == nil {
		return ln, nil
	}
	return nil, fmt.Errorf("port %d is in use and no free port was given: %w", port, err)
}

// IsAddrInUse reports whether a listen error means the port is taken.
func IsAddrInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	// Windows reports WSAEADDRINUSE, which does not unwrap to EADDRINUSE.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") || strings.Contains(msg, "only one usage of each socket address")
}

// AllowedHosts are the Host header values a loopback web UI answers: this
// machine's three spellings at the bound port. A page on evil.example that
// rebinds its name to 127.0.0.1 still sends Host: evil.example.
func AllowedHosts(port int) []string {
	p := strconv.Itoa(port)
	return []string{net.JoinHostPort("127.0.0.1", p), net.JoinHostPort("localhost", p), net.JoinHostPort("::1", p)}
}
