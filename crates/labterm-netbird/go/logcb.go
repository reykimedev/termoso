package main

/*
#include <stdlib.h>
typedef void (*tnb_log_fn)(const char *line, int len);
static void tnb_call_log(void *f, const char *line, int len) { ((tnb_log_fn)f)(line, len); }
*/
import "C"

import (
	"bytes"
	"os"
	"sync"
	"unsafe"
)

// NetBird's own log (ICE, relay, handshakes, routes) goes to the host's
// callback when it set one (tnb_set_log), so it ends up in Labterm's debug
// log. Without one it goes to stderr, which a Windows GUI app doesn't have.
var (
	logMu sync.Mutex
	logCb unsafe.Pointer
)

// logWriter hands each complete line to the callback.
type logWriter struct {
	mu  sync.Mutex
	buf []byte
}

var hostLog = &logWriter{}

func (w *logWriter) Write(p []byte) (int, error) {
	logMu.Lock()
	cb := logCb
	logMu.Unlock()
	if cb == nil {
		return os.Stderr.Write(p)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := bytes.TrimRight(w.buf[:i], "\r")
		if len(line) > 0 {
			cs := C.CBytes(line)
			C.tnb_call_log(cb, (*C.char)(cs), C.int(len(line)))
			C.free(cs)
		}
		w.buf = w.buf[i+1:]
	}
	// Drop a runaway line without an end rather than grow without bound.
	if len(w.buf) > 64*1024 {
		w.buf = w.buf[:0]
	}
	return len(p), nil
}

func setLogCallback(f unsafe.Pointer) {
	logMu.Lock()
	logCb = f
	logMu.Unlock()
}
