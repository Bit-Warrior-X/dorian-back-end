package api

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"vue-project-backend/internal/remotesvc"
	"vue-project-backend/internal/store"
)

const (
	defaultAccessLogLines = 200
	maxAccessLogLines     = 2000
	accessLogStreamMaxDur = 30 * time.Minute
	maxStreamsPerServer   = 3 // allow reconnects and multiple tabs
)

var (
	accessLogStreamMu     sync.Mutex
	accessLogStreamActive = make(map[int64]int)
)

type accessLogMessage struct {
	Line string `json:"line"`
}

func streamAccessLog(w http.ResponseWriter, r *http.Request, servers store.ServerStore, serverID int64) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	upgrader := websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool {
			return true
		},
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[api] GET /servers/%d/access-log/stream: websocket upgrade failed: %v", serverID, err)
		return
	}
	defer conn.Close()

	accessLogStreamMu.Lock()
	if accessLogStreamActive[serverID] >= maxStreamsPerServer {
		accessLogStreamMu.Unlock()
		_ = conn.WriteJSON(errorResponse{Error: "busy", Message: "access log stream already active for this server"})
		return
	}
	accessLogStreamActive[serverID]++
	accessLogStreamMu.Unlock()
	defer func() {
		accessLogStreamMu.Lock()
		if accessLogStreamActive[serverID] > 0 {
			accessLogStreamActive[serverID]--
		}
		if accessLogStreamActive[serverID] == 0 {
			delete(accessLogStreamActive, serverID)
		}
		accessLogStreamMu.Unlock()
	}()

	view, err := servers.GetView(r.Context(), serverID)
	if err != nil {
		if store.IsNotFound(err) {
			_ = conn.WriteJSON(errorResponse{Error: "not found", Message: "server not found"})
			return
		}
		_ = conn.WriteJSON(errorResponse{Error: "internal error", Message: "failed to load server"})
		return
	}

	ip := strings.TrimSpace(view.IP)
	user := strings.TrimSpace(view.SSHUser)
	password := strings.TrimSpace(view.SSHPassword)
	port := strings.TrimSpace(view.SSHPort)
	if port == "" {
		port = "22"
	}
	if ip == "" || user == "" || (password == "" && strings.TrimSpace(view.SSHPrivateKey) == "") {
		_ = conn.WriteJSON(errorResponse{Error: "bad request", Message: "server SSH credentials are missing"})
		return
	}

	lines := parseLogLines(r.URL.Query().Get("lines"))
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	logPath := sanitizeLogPath(rawPath)
	if rawPath != "" && logPath == "" {
		_ = conn.WriteJSON(errorResponse{Error: "bad request", Message: "path must be a log file under " + strings.Join(accessLogAllowedDirs, ", ")})
		return
	}

	dialCtx, cancelDial := context.WithTimeout(r.Context(), 8*time.Second)
	client, err := remotesvc.DialSSH(dialCtx, remotesvc.SSHTarget{
		Host: ip, User: user, Password: password, Port: port,
		PrivateKey: view.SSHPrivateKey, KeyPassphrase: view.SSHKeyPassphrase,
	})
	cancelDial()
	if err != nil {
		message := "failed to connect to server via SSH"
		if remotesvc.IsHostKeyMismatch(err) {
			message = err.Error()
		}
		_ = conn.WriteJSON(errorResponse{Error: "connection failed", Message: message})
		return
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		_ = conn.WriteJSON(errorResponse{Error: "connection failed", Message: "failed to create SSH session"})
		return
	}
	defer session.Close()

	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = conn.WriteJSON(errorResponse{Error: "stream error", Message: "failed to read access log"})
		return
	}

	cmd := fmt.Sprintf("tail -n %d -F %s", lines, logPath)
	if logPath == "" {
		cmd = defaultAccessLogTailCmd(lines)
	}
	if err := session.Start(cmd); err != nil {
		_ = conn.WriteJSON(errorResponse{Error: "stream error", Message: "failed to start log stream"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), accessLogStreamMaxDur)
	defer cancel()
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = session.Signal(ssh.SIGTERM)
			_ = session.Close()
			_ = client.Close()
		case <-done:
		}
	}()

	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				cancel()
				return
			}
		}
	}()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineCh := make(chan string, 64)
	go func() {
		defer close(lineCh)
		for scanner.Scan() {
			select {
			case <-ctx.Done():
				return
			default:
			}
			line := scanner.Text()
			if line != "" {
				select {
				case lineCh <- line:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-lineCh:
			if !ok {
				return
			}
			if err := conn.WriteJSON(accessLogMessage{Line: line}); err != nil {
				return
			}
		}
	}
}

func parseLogLines(raw string) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || parsed <= 0 {
		return defaultAccessLogLines
	}
	if parsed > maxAccessLogLines {
		return maxAccessLogLines
	}
	return parsed
}

// Athens access-log directories (current layout first, then legacy); keep in
// sync with remotesvc/edge_log_paths.go.
var athensAccessLogDirs = []string{
	"/usr/local/share/dorian/logs/athens/access",
	"/usr/local/share/dorian/athens/nginx/logs/access",
}

// defaultAccessLogTailCmd tails the newest Athens hourly access file when the
// client does not name one. Every interpolated value is a constant or an int.
func defaultAccessLogTailCmd(lines int) string {
	return fmt.Sprintf(
		`f=; for d in %s %s; do f=$(ls -1t "$d"/access-*.ndjson 2>/dev/null | head -n 1); [ -n "$f" ] && break; done; `+
			`if [ -z "$f" ]; then echo "no Athens access log found on this edge" >&2; exit 1; fi; exec tail -n %d -F "$f"`,
		athensAccessLogDirs[0], athensAccessLogDirs[1], lines)
}

// accessLogAllowedDirs are the edge log directories the stream may tail (see
// remotesvc/edge_log_paths.go for the current and legacy layouts). Anything
// else, e.g. /etc/shadow, is refused.
var accessLogAllowedDirs = []string{
	"/usr/local/share/dorian/logs/",
	"/usr/local/share/dorian/athens/nginx/logs/",
	"/usr/local/share/dorian/sparta/logs/",
	"/var/log/sparta/",
	"/var/log/nginx/",
}

// sanitizeLogPath returns raw when it is a plain absolute file path inside one of
// accessLogAllowedDirs, and "" otherwise. The result is interpolated into a
// shell command, so only [A-Za-z0-9/._-] are allowed.
func sanitizeLogPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." || seg == "." {
			return ""
		}
	}
	if strings.Contains(trimmed, "//") || strings.HasSuffix(trimmed, "/") {
		return ""
	}
	allowed := false
	for _, dir := range accessLogAllowedDirs {
		if strings.HasPrefix(trimmed, dir) {
			allowed = true
			break
		}
	}
	if !allowed {
		return ""
	}
	for _, r := range trimmed {
		if r == '/' || r == '.' || r == '-' || r == '_' {
			continue
		}
		if r >= 'a' && r <= 'z' {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			continue
		}
		if r >= '0' && r <= '9' {
			continue
		}
		return ""
	}
	return trimmed
}
