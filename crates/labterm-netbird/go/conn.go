package main

/*
#include <stdint.h>
*/
import "C"

import (
	"errors"
	"io"
	"net"
	"runtime/cgo"
	"sync"
	"unsafe"
)

// A connection the Rust side reads and writes through tnb_conn_*: Windows
// has no socket pair to hand over, so the bytes cross the FFI instead. Other
// platforms have it too, so the e2e test can run this path on Linux.
type conn struct {
	n      *node
	remote net.Conn
	once   sync.Once
}

func (c *conn) close() {
	c.once.Do(func() {
		c.remote.Close()
		untrack(c.n, c.remote)
	})
}

func connOf(h C.uintptr_t) (*conn, bool) {
	if h == 0 {
		return nil, false
	}
	c, ok := cgo.Handle(h).Value().(*conn)
	return c, ok
}

// tnb_dial_conn opens a TCP connection to host:port inside the network and
// returns its handle, or 0 with the error in *errOut (free with tnb_free).
// Release the handle with tnb_conn_free.
//
//export tnb_dial_conn
func tnb_dial_conn(h C.uintptr_t, host *C.char, port C.int, timeoutMs C.int, errOut **C.char) C.uintptr_t {
	return tnb_dial_conn_family(h, host, port, timeoutMs, C.int(famAuto), errOut)
}

// tnb_dial_conn_family is tnb_dial_conn with the host's IP version setting.
//
//export tnb_dial_conn_family
func tnb_dial_conn_family(h C.uintptr_t, host *C.char, port C.int, timeoutMs C.int, fam C.int, errOut **C.char) C.uintptr_t {
	*errOut = nil
	n, ok := lookup(h)
	if !ok {
		*errOut = cstr("node is not running")
		return 0
	}
	remote, err := dialRemote(n, C.GoString(host), int(port), int(timeoutMs), family(fam))
	if err != nil {
		*errOut = cstr(err.Error())
		return 0
	}
	return C.uintptr_t(cgo.NewHandle(&conn{n: n, remote: remote}))
}

// tnb_conn_read reads up to size bytes into buf; blocks. Returns the count,
// 0 at the end of the stream, or -1 once the connection failed or was
// closed.
//
//export tnb_conn_read
func tnb_conn_read(h C.uintptr_t, buf *C.char, size C.int) C.int {
	c, ok := connOf(h)
	if !ok || size <= 0 {
		return -1
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(size))
	n, err := c.remote.Read(b)
	if n > 0 {
		return C.int(n)
	}
	if errors.Is(err, io.EOF) {
		return 0
	}
	return -1
}

// tnb_conn_write writes all size bytes of buf; blocks. Returns 0, or -1 once
// the connection failed or was closed.
//
//export tnb_conn_write
func tnb_conn_write(h C.uintptr_t, buf *C.char, size C.int) C.int {
	c, ok := connOf(h)
	if !ok || size < 0 {
		return -1
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(size))
	if _, err := c.remote.Write(b); err != nil {
		return -1
	}
	return 0
}

// tnb_conn_close_write tells the remote end no more bytes follow.
//
//export tnb_conn_close_write
func tnb_conn_close_write(h C.uintptr_t) {
	c, ok := connOf(h)
	if !ok {
		return
	}
	if cw, ok := c.remote.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		c.close()
	}
}

// tnb_conn_close closes the connection, so a blocked read or write returns.
// The handle stays valid until tnb_conn_free.
//
//export tnb_conn_close
func tnb_conn_close(h C.uintptr_t) {
	if c, ok := connOf(h); ok {
		c.close()
	}
}

// tnb_conn_free closes the connection and frees its handle. Call it once,
// after every other call on the handle has returned.
//
//export tnb_conn_free
func tnb_conn_free(h C.uintptr_t) {
	c, ok := connOf(h)
	if !ok {
		return
	}
	c.close()
	cgo.Handle(h).Delete()
}
