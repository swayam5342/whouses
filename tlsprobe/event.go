// Package tlsprobe captures what processes write to TLS connections, before it
// is encrypted. It passes buffers to a Handler and keeps nothing.
package tlsprobe

import "time"

// Event is up to 4 KiB of one TLS write.
type Event struct {
	Time      time.Time
	PID       uint32 // 0 if the process is outside this PID namespace
	Start     uint64 // process start in clock ticks after boot, as in /proc/<pid>/stat
	Comm      string // process name
	Conn      uint64 // SSL* address
	Offset    uint32 // where Data starts within the write
	Data      []byte // valid only until Handle returns
	Truncated bool   // the write continues, but the rest was not captured
}

// Handler receives events. Both methods are called from the same goroutine.
type Handler interface {
	Handle(ev *Event)
	// Tick is called about once a second, with the number of writes that could
	// not be captured since the last call.
	Tick(now time.Time, lost uint64)
}
