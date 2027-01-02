package server

import (
	"io"
	"sync"
	"testing"
)

// TestLeavingTheLogWhileItIsWritten: the browser leaves the log page while the workers write
// to the log. The server goes on.
func TestLeavingTheLogWhileItIsWritten(t *testing.T) {
	sink := &logSinkT{cap: 10, subs: map[chan LogLine]struct{}{}, out: io.Discard}
	stop := make(chan struct{})
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					sink.add(LogLine{Text: "x"})
				}
			}
		})
	}
	for range 50_000 {
		_, leave := sink.subscribe()
		leave()
	}
	close(stop)
	writers.Wait()
}
