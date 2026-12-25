// Package bastionvm provides zero-dependency cgo bindings for libbastion_vm (v1.0.0).
package bastionvm

/*
#cgo CFLAGS: -I${SRCDIR}/../../core/include
#cgo LDFLAGS: -L${SRCDIR}/../../build -lbastion_vm
#include "bastion_vm.h"
#include <stdlib.h>
*/
import "C"
import "unsafe"

const (
	StatusOK             int32 = C.BVM_OK
	ErrSealed            int32 = C.BVM_ERR_SEALED
	ErrRevoked           int32 = C.BVM_ERR_REVOKED
	ErrTemporal          int32 = C.BVM_ERR_TEMPORAL
	ErrSchema            int32 = C.BVM_ERR_SCHEMA
	ErrSSRF              int32 = C.BVM_ERR_SSRF
	ErrReplayConflict    int32 = C.BVM_ERR_REPLAY_CONFLICT
	ErrPostFailed        int32 = C.BVM_ERR_POST_FAILED
)

// Version returns the native library version string ("1.0.0").
func Version() string {
	return C.GoString(C.bvm_version())
}

// ABIVersion returns the C11 ABI version number.
func ABIVersion() uint32 {
	return uint32(C.bvm_abi_version())
}

// PlatformCaps returns the hardware/OS capability bitmask.
func PlatformCaps() uint32 {
	return uint32(C.bvm_platform_caps())
}

// CheckSSRF validates an egress URL deterministically against SSRF & private CIDR rules.
func CheckSSRF(url string, requireHTTPS bool) int32 {
	var pol C.bvm_ssrf_policy_t
	req := C.int(0)
	if requireHTTPS {
		req = 1
	}
	C.bvm_ssrf_policy_init(&pol, req)
	cs := C.CString(url)
	defer C.free(unsafe.Pointer(cs))
	return int32(C.bvm_ssrf_check(&pol, cs, C.size_t(len(url))))
}

// SHA256 computes the FIPS 180-4 SHA-256 digest of data.
func SHA256(data []byte) [32]byte {
	var out [32]byte
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	C.bvm_sha256(ptr, C.size_t(len(data)), (*C.uint8_t)(unsafe.Pointer(&out[0])))
	return out
}

// SHA3_256 computes the FIPS 202 SHA3-256 digest of data.
func SHA3_256(data []byte) [32]byte {
	var out [32]byte
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	C.bvm_sha3_256(ptr, C.size_t(len(data)), (*C.uint8_t)(unsafe.Pointer(&out[0])))
	return out
}

// DLPClassify evaluates text against source-code, SQL-AST, financial, and entropy rules.
func DLPClassify(text string, entropyThreshold float64) bool {
	var res C.bvm_dlp_result_t
	cs := C.CString(text)
	defer C.free(unsafe.Pointer(cs))
	C.bvm_dlp_classify(cs, C.size_t(len(text)), C.double(entropyThreshold), &res)
	return res.blocked != 0
}
