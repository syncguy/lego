// Test-only bridge, copied to GOROOT as *_test.go. No production build uses it.
package windows

import "syscall"

func LegoRNGABISetProc(p *syscall.LazyProc) func() {
    old := procSystemFunction036
    procSystemFunction036 = p
    return func() { procSystemFunction036 = old }
}
