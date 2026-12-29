package main

import (
	"golang.org/x/sys/unix"
	"os"
	"runtime"
	"testing"
	"unsafe"
)

// Optional capability check inside the isolated test namespace only.
// A two-instruction TC classifier returns TC_ACT_OK. No attach or pin.
func checkClassifier(t *testing.T) {
	if os.Getenv("LOTSMAN_BPF_TEST") != "1" || runtime.GOARCH != "arm64" {
		return
	}
	insns := [16]byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95}
	license := [4]byte{'G', 'P', 'L', 0}
	attr := struct {
		Kind, Count      uint32
		Program, License uint64
		Pad              [120]byte
	}{Kind: unix.BPF_PROG_TYPE_SCHED_CLS, Count: 2,
		Program: uint64(uintptr(unsafe.Pointer(&insns[0]))), License: uint64(uintptr(unsafe.Pointer(&license[0])))}
	var pin runtime.Pinner
	pin.Pin(&insns)
	pin.Pin(&license)
	defer pin.Unpin()
	fd, _, err := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_LOAD, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if err != 0 {
		t.Logf("TC program load unavailable: %v", err)
		return
	}
	unix.Close(int(fd))
	t.Log("TC program load OK, no attachment")
}
