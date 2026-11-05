// Package tcpplane serves raw TCP sessions (register mode: tcp). It
// allocates one listener port per session from a configured range and
// pipes every accepted TCP connection through exactly one of the
// session's standing data connections — raw bytes in both directions,
// no HTTP framing (RFC-0001, Section 5.4).
package tcpplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"xport.dev/relay/internal/session"
)

// acquireTimeout mirrors the HTTP data plane: how long an accepted TCP
// connection waits for a client data connection before giving up.
const acquireTimeout = 10 * time.Second

// ErrExhausted is returned when no port in the configured range is free.
var ErrExhausted = errors.New("no free tcp port in the configured range")

// ErrDisabled is returned when TCP support is not configured.
var ErrDisabled = errors.New("tcp tunnels are not available on this relay")

// Manager owns the pool of per-session TCP listeners.
type Manager struct {
	host       string
	portMin    int
	portMax    int
	publicHost string
	log        *slog.Logger

	mu     sync.Mutex
	active map[int]net.Listener
}

// New builds a Manager from the resolved configuration. It returns nil
// when TCP support is disabled — the control plane then rejects tcp
// registrations.
func New(enabled bool, host string, portMin, portMax int, publicHost string, log *slog.Logger) *Manager {
	if !enabled {
		return nil
	}
	if log == nil {
		log = slog.Default()
	}
	if host == "" {
		host = "0.0.0.0"
	}
	if portMin <= 0 {
		portMin = 12000
	}
	if portMax < portMin {
		portMax = portMin
	}
	if publicHost == "" {
		publicHost = "localhost"
	}
	return &Manager{
		host:       host,
		portMin:    portMin,
		portMax:    portMax,
		publicHost: publicHost,
		log:        log,
		active:     map[int]net.Listener{},
	}
}

// Allocate reserves a free port in the range, starts accepting, and
// returns the public address (host:port) clients should dial plus the
// allocated port. The caller stamps the port onto the session via
// Registry.Update — the reporter's Snapshot reads it concurrently, so
// the manager must not write session fields itself. The listener lives
// until the session ends: the release is registered as a session close
// hook, so unregister, expiry, and cleanup all free the port.
func (m *Manager) Allocate(sess *session.Session) (string, int, error) {
	port, ln, err := m.listen()
	if err != nil {
		return "", 0, err
	}
	m.mu.Lock()
	m.active[port] = ln
	m.mu.Unlock()

	sess.OnClose(func() { m.release(port) })
	go m.acceptLoop(sess, ln, port)
	return net.JoinHostPort(m.publicHost, fmt.Sprint(port)), port, nil
}

// listen binds the first free port in the configured range.
func (m *Manager) listen() (int, net.Listener, error) {
	for port := m.portMin; port <= m.portMax; port++ {
		ln, err := net.Listen("tcp", net.JoinHostPort(m.host, fmt.Sprint(port)))
		if err == nil {
			return port, ln, nil
		}
	}
	return 0, nil, ErrExhausted
}

// release closes the listener and frees the port. Idempotent.
func (m *Manager) release(port int) {
	m.mu.Lock()
	ln, ok := m.active[port]
	delete(m.active, port)
	m.mu.Unlock()
	if ok {
		_ = ln.Close()
	}
}

// Ports returns the number of active listeners (metrics and tests).
func (m *Manager) Ports() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}

// acceptLoop serves one session's listener until it is released or dies.
func (m *Manager) acceptLoop(sess *session.Session, ln net.Listener, port int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return // listener released or dead
		}
		go m.pipe(sess, conn, port)
	}
}

// pipe bridges one accepted TCP connection through one queued client
// data connection. Bytes flow raw in both directions; when either side
// ends, both are closed (the client replaces the consumed data
// connection).
func (m *Manager) pipe(sess *session.Session, conn net.Conn, port int) {
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), acquireTimeout)
	dc, err := sess.AcquireData(ctx, acquireTimeout)
	cancel()
	if err != nil {
		m.log.Warn("tcp: no data connection for session", "name", sess.Name, "port", port, "err", err)
		return
	}
	defer dc.Close()

	m.log.Debug("tcp: connection bridged", "name", sess.Name, "port", port, "remote", conn.RemoteAddr())
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(dc, conn) // visitor → client
		_ = dc.Close()
		_ = conn.Close()
		close(done)
	}()
	_, _ = io.Copy(conn, dc) // client → visitor
	// Whichever direction ends first closes both sides: that unblocks
	// the surviving copy (data connections are one-shot).
	_ = dc.Close()
	_ = conn.Close()
	<-done
}
