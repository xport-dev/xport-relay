// Package wsio adapts a WebSocket connection to a byte stream
// (io.Reader / io.Writer) over binary messages.
package wsio

import (
	"context"
	"io"
	"sync"

	"github.com/coder/websocket"
)

// Stream presents a WebSocket as a byte stream: each Write becomes one
// binary message; reads concatenate binary message payloads. Incoming
// text messages are ignored.
type Stream struct {
	ctx  context.Context
	conn *websocket.Conn
	r    io.Reader
	mu   sync.Mutex
}

// NewStream wraps conn. The context bounds all I/O.
func NewStream(ctx context.Context, conn *websocket.Conn) *Stream {
	return &Stream{ctx: ctx, conn: conn}
}

// Read reads from the current binary message, moving to the next one on
// EOF.
func (s *Stream) Read(p []byte) (int, error) {
	for {
		if s.r == nil {
			mt, r, err := s.conn.Reader(s.ctx)
			if err != nil {
				return 0, err
			}
			if mt != websocket.MessageBinary {
				continue
			}
			s.r = r
		}

		n, err := s.r.Read(p)
		if err == io.EOF {
			s.r = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

// Write sends p as one binary message.
func (s *Stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.conn.Write(s.ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close closes the underlying WebSocket.
func (s *Stream) Close() error {
	s.conn.Close(websocket.StatusNormalClosure, "stream closed")
	return nil
}
