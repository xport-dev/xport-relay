package tcpplane

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"xport.dev/relay/internal/session"
)

// testManager builds a manager on a small port range. Port 0 lets the OS
// pick free ports while the range logic stays under test.
func testManager(t *testing.T) *Manager {
	t.Helper()
	m := New(true, "127.0.0.1", 0, 0, "tcp.example.test", nil)
	if m == nil {
		t.Fatal("New returned nil for enabled manager")
	}
	// Force a real, deterministic range for allocation tests.
	m.portMin, m.portMax = 23100, 23110
	return m
}

func TestNewDisabledReturnsNil(t *testing.T) {
	if m := New(false, "127.0.0.1", 12000, 12999, "tcp.example.test", nil); m != nil {
		t.Error("New with enabled=false must return nil")
	}
}

func TestAllocateAndReleaseOnSessionClose(t *testing.T) {
	m := testManager(t)
	reg := session.NewRegistry()
	sess, err := reg.Register("tc1", "localhost:5432", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	addr, _, err := m.Allocate(sess)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if !strings.HasPrefix(addr, "tcp.example.test:") {
		t.Errorf("addr = %q, want tcp.example.test:<port>", addr)
	}
	port, err := strconv.Atoi(strings.TrimPrefix(addr, "tcp.example.test:"))
	if err != nil || port < 23100 || port > 23110 {
		t.Errorf("port %d outside configured range", port)
	}
	if m.Ports() != 1 {
		t.Errorf("Ports() = %d, want 1", m.Ports())
	}

	// The port must actually accept connections.
	probe, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dialing allocated port: %v", err)
	}
	_ = probe.Close()

	reg.Unregister("tc1") // triggers the close hook
	deadline := time.Now().Add(2 * time.Second)
	for m.Ports() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("port not released after session close")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The released port is reusable by a new session.
	sess2, err := reg.Register("tc2", "localhost:5432", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Allocate(sess2); err != nil {
		t.Fatalf("re-Allocate after release: %v", err)
	}
	reg.Unregister("tc2")
}

func TestPipeBridgesRawBytes(t *testing.T) {
	m := testManager(t)
	reg := session.NewRegistry()
	sess, err := reg.Register("tc3", "unused:1", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	// The fake client side of the data connection.
	clientEnd, relayEnd := net.Pipe()
	defer clientEnd.Close()

	addr, _, err := m.Allocate(sess)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	// Serve one data connection when the relay asks for it.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = sess.QueueData(ctx, relayEnd)
	}()

	conn, err := net.DialTimeout("tcp", dialAddr(addr), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// visitor → client
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(clientEnd, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("client got %q, %v — want ping", buf, err)
	}

	// client → visitor
	if _, err := clientEnd.Write([]byte("pong")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	buf = make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("visitor got %q, %v — want pong", buf, err)
	}
	reg.Unregister("tc3")
}

// dialAddr rewrites the advertised public host to the loopback the test
// listener actually bound.
func dialAddr(advertised string) string {
	_, port, _ := net.SplitHostPort(advertised)
	return net.JoinHostPort("127.0.0.1", port)
}
