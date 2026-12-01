package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// holderClient asks a taken port who holds it; a loopback answer is quick.
var holderClient = &http.Client{Timeout: 700 * time.Millisecond}

// PortHolder names what listens at addr, by asking its /healthz for JSON:
// the sange-family tools answer {"app": "<name>"} (sange only when asked for
// JSON). A plain "ok" is what sange answered before it named itself, and what
// many other programs answer, so it names no one for sure. Anything else, or
// nothing, is "another program". It reads at most 4 KiB.
func PortHolder(addr string) string {
	const other = "another program"
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return other
	}
	req.Header.Set("Accept", "application/json")
	resp, err := holderClient.Do(req)
	if err != nil {
		return other
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return other
	}
	if strings.TrimSpace(string(body)) == "ok" {
		return "an older sange, or another program answering ok"
	}
	var h struct {
		App string `json:"app"`
	}
	if json.Unmarshal(body, &h) == nil {
		switch h.App {
		case "authama", "sange":
			return h.App
		case "imprimatur":
			return "another imprimatur web UI"
		}
	}
	return other
}

// PortTakenHint says what holds the taken port at addr and how to see its
// process.
func PortTakenHint(addr string) string {
	_, port, _ := net.SplitHostPort(addr)
	return fmt.Sprintf("port %s is in use by %s (see its process with `lsof -nP -iTCP:%s -sTCP:LISTEN`)", port, PortHolder(addr), port)
}
