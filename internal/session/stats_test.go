package session

import (
	"sync"
	"testing"
	"time"
)

func TestAddBytesAccumulates(t *testing.T) {
	reg := NewRegistry()
	s, err := reg.Register("demo", "http://localhost:3000", "", time.Hour, time.Hour, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent writers must not lose updates: the data plane counts
	// from many request goroutines at once.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.AddBytes(100, 10)
		}()
	}
	wg.Wait()

	out, in := s.Bytes()
	if out != 1000 || in != 100 {
		t.Fatalf("bytes = %d/%d, want 1000/100", out, in)
	}
}
