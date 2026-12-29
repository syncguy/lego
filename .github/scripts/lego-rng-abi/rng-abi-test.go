// Copied into the temporary GOROOT as *_test.go only by laboratory CI.
// Exercise the actual generated wrapper with a synthetic DLL return value.
package windows

import (
    "bytes"
    "os"
    "syscall"
    "testing"
    "unsafe"
)

func TestLegoRNGABI(t *testing.T) {
    mode := os.Getenv("LEGO_RNG_MODE")
    if mode != "baseline" && mode != "candidate" {
        t.Fatal("missing valid diagnostic mode")
    }
    dllPath := os.Getenv("LEGO_RNG_SHIM")
    if dllPath == "" {
        t.Fatal("missing synthetic shim path")
    }
    dll := syscall.NewLazyDLL(dllPath)
    original := procSystemFunction036
    defer func() { procSystemFunction036 = original }()
    for _, tc := range []struct {
        name string
        raw uintptr
        lastError syscall.Errno
        success bool
    }{
        {"FailZero", 0, 0, false},
        {"FailZeroError", 0, syscall.ERROR_ACCESS_DENIED, false},
        {"FailUpper", 0x100, 0, false},
        {"FailUpperError", 0x100, syscall.ERROR_ACCESS_DENIED, false},
        {"Success", 1, 0, true},
        {"SuccessUpper", 0x101, 0, true},
    } {
        t.Run(tc.name, func(t *testing.T) {
            proc := dll.NewProc(tc.name)
            rawBuf := bytes.Repeat([]byte{0xA5}, 32)
            raw, _, last := syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&rawBuf[0])), uintptr(len(rawBuf)))
            if raw != tc.raw || last != tc.lastError {
                t.Fatalf("shim control: got raw=%#x last=%v; want raw=%#x last=%v", raw, last, tc.raw, tc.lastError)
            }
            expectedByte := byte(0xA5)
            if tc.success {
                expectedByte = 0x5A
            }
            if !bytes.Equal(rawBuf, bytes.Repeat([]byte{expectedByte}, len(rawBuf))) {
                t.Fatal("raw shim writes differ from control")
            }
            procSystemFunction036 = proc
            buf := bytes.Repeat([]byte{0xA5}, 32)
            err := RtlGenRandom(buf)
            reproduced := mode == "baseline" && !tc.success && tc.raw != 0
            wantError := !tc.success && !reproduced
            if (err != nil) != wantError {
                t.Fatalf("wrapper result: mode=%s raw=%#x got err=%v; wantError=%v", mode, raw, err, wantError)
            }
            if !bytes.Equal(buf, bytes.Repeat([]byte{expectedByte}, len(buf))) {
                t.Fatal("wrapper buffer differs from control")
            }
            if reproduced {
                t.Logf("BUG_REPRODUCED mode=%s raw=%#x false BOOLEAN, wrapper returned nil", mode, raw)
            } else {
                t.Logf("CONTROL_PASS mode=%s raw=%#x wantError=%t err=%v", mode, raw, wantError, err)
            }
        })
    }
}
