package web

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

type fakeListener struct{ net.Listener }

// fakeListen binds nothing: taken ports answer EADDRINUSE.
func fakeListen(taken map[int]bool, tried *[]string) ListenFunc {
	return func(_, addr string) (net.Listener, error) {
		*tried = append(*tried, addr)
		_, p, _ := net.SplitHostPort(addr)
		n, _ := strconv.Atoi(p)
		if taken[n] {
			return nil, &net.OpError{Op: "listen", Err: syscall.EADDRINUSE}
		}
		return fakeListener{}, nil
	}
}

// A taken default port moves straight to a port the OS picks, never to the
// ports above it (7824 and up sit beside the sange-family ports, and the OS
// picks from its ephemeral range, which holds none of them); a pinned port
// fails when taken (owner decision 2026-11-25).
func TestListenFallsBackUnlessPinned(t *testing.T) {
	if DefaultPort != 7823 {
		t.Fatalf("DefaultPort is %d; imprimatur's is 7823 (authama 7822, sange 7821)", DefaultPort)
	}
	var tried []string
	if _, err := Listen(fakeListen(map[int]bool{7823: true}, &tried), "127.0.0.1", 7823, false, DefaultPortAttempts); err != nil {
		t.Fatal(err)
	}
	if strings.Join(tried, ",") != "127.0.0.1:7823,127.0.0.1:0" {
		t.Fatalf("tried %v, want the port and then an OS-picked one", tried)
	}
	tried = nil
	_, err := Listen(fakeListen(map[int]bool{7900: true}, &tried), "127.0.0.1", 7900, true, DefaultPortAttempts)
	if err == nil || len(tried) != 1 || !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("a pinned, taken port: %v after %v", err, tried)
	}
}

func TestAllowedHostsAreThisMachineAtThePort(t *testing.T) {
	got := AllowedHosts(7823)
	want := []string{"127.0.0.1:7823", "localhost:7823", "[::1]:7823"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v, want %v", got, want)
		}
	}
}
