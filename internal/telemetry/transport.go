package telemetry

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	guestSocketMode   = 0o600
	maxUnixSocketPath = 107
	connReadTimeout   = 2 * time.Second
)

var (
	// ErrFrameTooLarge indicates a guest telemetry frame exceeded max_event_bytes.
	ErrFrameTooLarge = errors.New("guest telemetry frame exceeds max_event_bytes")
	// ErrUnauthorizedGuest indicates an invalid or missing guest session auth token.
	ErrUnauthorizedGuest = errors.New("unauthorized guest telemetry token")
)

type guestServer struct {
	socketPath  string
	authToken   string
	requireAuth bool
	maxBytes    int
	onFrame     func(GuestFrame)
	onReject    func(kind string)

	ln     net.Listener
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
}

func startGuestServer(
	sessionDir string,
	authToken string,
	requireAuth bool,
	maxBytes int,
	onFrame func(GuestFrame),
	onReject func(kind string),
) (*guestServer, error) {
	sockPath := filepath.Join(sessionDir, "guest.sock")
	if len(sockPath) > maxUnixSocketPath {
		return nil, fmt.Errorf("guest socket path length %d exceeds Linux sun_path limit (%d)", len(sockPath), maxUnixSocketPath)
	}
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket %q", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, err
		}
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen guest telemetry socket %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, guestSocketMode); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod guest telemetry socket: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	gs := &guestServer{
		socketPath:  sockPath,
		authToken:   authToken,
		requireAuth: requireAuth,
		maxBytes:    maxBytes,
		onFrame:     onFrame,
		onReject:    onReject,
		ln:          ln,
		ctx:         ctx,
		cancel:      cancel,
	}

	gs.wg.Add(1)
	go gs.acceptLoop()
	return gs, nil
}

func (g *guestServer) acceptLoop() {
	defer g.wg.Done()
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		g.wg.Add(1)
		go g.handleConn(conn)
	}
}

func (g *guestServer) handleConn(conn net.Conn) {
	defer g.wg.Done()
	defer func() { _ = conn.Close() }()

	reader := bufio.NewReaderSize(conn, g.maxBytes+64)
	for {
		if g.ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(connReadTimeout))

		line, isPrefix, err := reader.ReadLine()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if !errors.Is(err, io.EOF) && g.ctx.Err() == nil && len(line) > 0 {
				g.onReject("malformed")
			}
			return
		}
		if isPrefix || len(line) > g.maxBytes {
			g.onReject("oversized")
			return
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}

		var frame GuestFrame
		if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
			g.onReject("malformed")
			continue
		}

		if g.requireAuth {
			if subtle.ConstantTimeCompare([]byte(frame.AuthToken), []byte(g.authToken)) != 1 {
				g.onReject("auth")
				continue
			}
		}

		g.onFrame(frame)
	}
}

func (g *guestServer) Stop(timeout time.Duration) {
	g.cancel()
	_ = g.ln.Close()

	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
	_ = os.Remove(g.socketPath)
}
