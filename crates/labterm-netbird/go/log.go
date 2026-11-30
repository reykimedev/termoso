package main

import "C"

import "unsafe"

// tnb_set_log sets the function that receives NetBird's log lines
// (void f(const char *line, int len), line not NUL-terminated); NULL sends
// them to stderr again. Call it before tnb_start.
//
//export tnb_set_log
func tnb_set_log(f unsafe.Pointer) {
	setLogCallback(f)
}
