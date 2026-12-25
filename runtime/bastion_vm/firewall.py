"""Injection, Vault, Canary, and Anomaly firewall wrappers over libbastion_vm."""

import ctypes as C

from .abi import BvmAnomalyResult, BvmInjResult, load_lib


def _u8_buf(data: bytes):
    return (C.c_uint8 * len(data)).from_buffer_copy(data)


class InjectionGuard:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_injection_scan.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmInjResult)]
        self._lib.bvm_injection_scan.restype = C.c_int32

    def scan(self, text: str) -> dict:
        raw = text.encode("utf-8")
        res = BvmInjResult()
        st = self._lib.bvm_injection_scan(raw, len(raw), C.byref(res))
        return {"status": st, "action": res.action, "score": res.score, "flags": res.flags}


class EncryptedVault:
    def __init__(self, master_key: bytes, session_id: str) -> None:
        self._lib = load_lib()
        self._lib.bvm_vault_create.argtypes = [C.c_uint8 * 32, C.c_char_p]
        self._lib.bvm_vault_create.restype = C.c_void_p
        self._lib.bvm_vault_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_vault_redact.argtypes = [
            C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t,
            C.POINTER(C.c_size_t), C.POINTER(C.c_uint32),
        ]
        self._lib.bvm_vault_redact.restype = C.c_int32
        self._lib.bvm_vault_restore.argtypes = [
            C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t,
            C.POINTER(C.c_size_t),
        ]
        self._lib.bvm_vault_restore.restype = C.c_int32
        self._v = self._lib.bvm_vault_create(_u8_buf(master_key), session_id.encode())

    def redact(self, text: str) -> tuple[str, int]:
        raw = text.encode("utf-8")
        cap = max(len(raw) * 2 + 256, 512)
        out = C.create_string_buffer(cap)
        olen, cnt = C.c_size_t(0), C.c_uint32(0)
        self._lib.bvm_vault_redact(self._v, raw, len(raw), out, cap, C.byref(olen), C.byref(cnt))
        return out.raw[:olen.value].decode("utf-8"), int(cnt.value)

    def restore(self, text: str) -> str:
        raw = text.encode("utf-8")
        cap = max(len(raw) * 4 + 256, 1024)
        out = C.create_string_buffer(cap)
        olen = C.c_size_t(0)
        self._lib.bvm_vault_restore(self._v, raw, len(raw), out, cap, C.byref(olen))
        return out.raw[:olen.value].decode("utf-8")

    def close(self) -> None:
        if self._v:
            self._lib.bvm_vault_destroy(self._v)
            self._v = None

    def __del__(self) -> None:
        self.close()


class CanaryKillSwitch:
    def __init__(self, master_key: bytes, session_id: str) -> None:
        self._lib = load_lib()
        self._lib.bvm_canary_create.argtypes = [C.c_uint8 * 32, C.c_char_p]
        self._lib.bvm_canary_create.restype = C.c_void_p
        self._lib.bvm_canary_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_canary_token_visible.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
        self._lib.bvm_canary_token_visible.restype = C.c_int32
        self._lib.bvm_canary_scan_outbound.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
        self._lib.bvm_canary_scan_outbound.restype = C.c_int32
        self._lib.bvm_canary_is_killed.argtypes = [C.c_void_p]
        self._lib.bvm_canary_is_killed.restype = C.c_int
        self._lib.bvm_canary_reset_kill.argtypes = [C.c_void_p]
        self._c = self._lib.bvm_canary_create(_u8_buf(master_key), session_id.encode())

    def token(self) -> str:
        buf = C.create_string_buffer(64)
        self._lib.bvm_canary_token_visible(self._c, buf, 64)
        return buf.value.decode("utf-8")

    def scan_outbound(self, text: str) -> int:
        raw = text.encode("utf-8")
        return int(self._lib.bvm_canary_scan_outbound(self._c, raw, len(raw)))

    def is_killed(self) -> bool:
        return bool(self._lib.bvm_canary_is_killed(self._c))

    def reset(self) -> None:
        self._lib.bvm_canary_reset_kill(self._c)

    def close(self) -> None:
        if self._c:
            self._lib.bvm_canary_destroy(self._c)
            self._c = None

    def __del__(self) -> None:
        self.close()


class AnomalyGuard:
    def __init__(self, alpha: float = 0.1, z_threshold: float = 4.0, warmup: int = 20) -> None:
        self._lib = load_lib()
        self._lib.bvm_anomaly_create.argtypes = [C.c_double, C.c_double, C.c_uint32]
        self._lib.bvm_anomaly_create.restype = C.c_void_p
        self._lib.bvm_anomaly_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_anomaly_observe.argtypes = [
            C.c_void_p, C.c_char_p, C.c_uint32, C.c_double, C.POINTER(BvmAnomalyResult),
        ]
        self._lib.bvm_anomaly_observe.restype = C.c_int32
        self._g = self._lib.bvm_anomaly_create(alpha, z_threshold, warmup)

    def observe(self, agent_id: str, metric: int, value: float) -> dict:
        res = BvmAnomalyResult()
        st = self._lib.bvm_anomaly_observe(self._g, agent_id.encode(), metric, float(value), C.byref(res))
        return {"status": st, "state": res.state, "z_score": res.z_score}

    def close(self) -> None:
        if self._g:
            self._lib.bvm_anomaly_destroy(self._g)
            self._g = None

    def __del__(self) -> None:
        self.close()
