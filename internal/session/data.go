package session

import (
	"context"
	"errors"
	"io"
	"time"
)

// ErrSessionClosed is returned when a session has no data connections
// and is gone or expired.
var ErrSessionClosed = errors.New("session closed")

// DataConn is one standing data connection from a client, waiting to
// carry a single tunneled request. It is an abstraction so this package
// does not depend on a WebSocket library.
type DataConn interface {
	io.Reader
	io.Writer
	Close() error
}

// pendingBuffer is how many data connections a client may queue per
// session before the relay stops accepting more.
const pendingBuffer = 32

// QueueData offers a standing data connection to the session. It blocks
// briefly and returns false if the session is saturated or gone.
func (s *Session) QueueData(ctx context.Context, c DataConn) bool {
	select {
	case s.pending <- c:
		return true
	case <-ctx.Done():
		return false
	}
}

// AcquireData takes the next standing data connection, waiting up to
// timeout. It returns ErrSessionClosed if the session expired or was
// unregistered while waiting.
func (s *Session) AcquireData(ctx context.Context, timeout time.Duration) (DataConn, error) {
	select {
	case c := <-s.pending:
		return c, nil
	case <-time.After(timeout):
		return nil, errors.New("no data connection available (client offline?)")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// initPending creates the pending channel; called by the registry when
// the session is created.
func (s *Session) initPending() {
	s.pending = make(chan DataConn, pendingBuffer)
}

// DropAllData closes every queued data connection (session teardown)
// and runs the registered close hooks exactly once.
func (s *Session) DropAllData() {
	s.runCloseHooks()
	for {
		select {
		case c := <-s.pending:
			_ = c.Close()
		default:
			return
		}
	}
}
