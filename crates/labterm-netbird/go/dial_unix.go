//go:build !windows

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
)

// tnb_dial opens a TCP connection to host:port inside the network and
// returns a file descriptor (one end of a Unix socket pair) that carries its
// bytes, or -1 with the error in *errOut (free with tnb_free).
//
//export tnb_dial
func tnb_dial(h C.uintptr_t, host *C.char, port C.int, timeoutMs C.int, errOut **C.char) C.int {
	return tnb_dial_family(h, host, port, timeoutMs, C.int(famAuto), errOut)
}

// tnb_dial_family is tnb_dial with the host's IP version setting (see
// family): which address families a name may use, and which goes first.
//
//export tnb_dial_family
func tnb_dial_family(h C.uintptr_t, host *C.char, port C.int, timeoutMs C.int, fam C.int, errOut **C.char) C.int {
	*errOut = nil
	n, ok := lookup(h)
	if !ok {
		*errOut = cstr("node is not running")
		return -1
	}
	remote, err := dialRemote(n, C.GoString(host), int(port), int(timeoutMs), family(fam))
	if err != nil {
		*errOut = cstr(err.Error())
		return -1
	}
	fds, err := socketpair()
	if err != nil {
		untrack(n, remote)
		remote.Close()
		*errOut = cstr(fmt.Sprintf("socketpair: %v", err))
		return -1
	}
	f := os.NewFile(uintptr(fds[0]), "netbird-conn")
	local, err := net.FileConn(f)
	f.Close()
	if err != nil {
		syscall.Close(fds[1])
		untrack(n, remote)
		remote.Close()
		*errOut = cstr(fmt.Sprintf("fileconn: %v", err))
		return -1
	}
	go pipe(n, local, remote)
	return C.int(fds[1])
}

func pipe(n *node, local, remote net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(remote, local)
	go cp(local, remote)
	<-done
	<-done
	local.Close()
	remote.Close()
	untrack(n, remote)
}

// socketpair returns a connected Unix stream pair, both ends close-on-exec.
// SOCK_CLOEXEC is Linux/BSD only (macOS lacks it), so the flag is set after
// the call, holding ForkLock as the standard library does.
func socketpair() ([2]int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return fds, err
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return fds, nil
}
