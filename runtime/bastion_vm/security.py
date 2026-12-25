"""Security & firewall subsystem wrappers over libbastion_vm."""

import ctypes as C
from .abi import (
    BVM_OK,
    BvmAnomalyResult,
    BvmDiffProof,
    BvmExecResult,
    BvmInjResult,
    BvmPolicyBundle,
    BvmProgram,
    BvmProofReport,
    BvmRequestCtx,
    load_lib,
)


def _u8_buf(data: bytes):
    return (C.c_uint8 * len(data)).from_buffer_copy(data)


class BastionVM:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_compile.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmProgram)]
        self._lib.bvm_compile.restype = C.c_int32
        self._lib.bvm_exec.argtypes = [
            C.POINTER(BvmProgram), C.POINTER(BvmRequestCtx),
            C.c_uint32, C.POINTER(BvmExecResult),
        ]
        self._lib.bvm_exec.restype = C.c_int32

    def compile(self, dsl: str) -> BvmProgram:
        raw = dsl.encode("utf-8")
        prog = BvmProgram()
        st = self._lib.bvm_compile(raw, len(raw), C.byref(prog))
        if st != BVM_OK:
            raise ValueError(f"bvm_compile failed: {st}")
        return prog

    def execute(self, prog: BvmProgram, tool: str, role: str = "user",
                path: str = "/", amount: float = 0.0, taint_level: int = 0,
                max_fuel: int = 256) -> dict:
        ctx = BvmRequestCtx(
            tool=tool.encode("utf-8"), role=role.encode("utf-8"),
            path=path.encode("utf-8"), amount=float(amount),
            taint_level=int(taint_level),
        )
        res = BvmExecResult()
        st = self._lib.bvm_exec(C.byref(prog), C.byref(ctx), max_fuel, C.byref(res))
        return {"status": st, "verdict": res.verdict, "fuel_used": res.fuel_used,
                "matched_rule": res.matched_rule}


class PolicyBundle:
    def __init__(self, trusted_pk: bytes) -> None:
        self._lib = load_lib()
        self._lib.bvm_bundle_sign.argtypes = [
            C.POINTER(BvmProgram), C.c_uint64, C.c_uint64,
            C.c_char_p, C.c_uint8 * 64, C.POINTER(BvmPolicyBundle),
        ]
        self._lib.bvm_bundle_sign.restype = C.c_int32
        self._lib.bvm_bundle_store_create.argtypes = [C.c_uint8 * 32]
        self._lib.bvm_bundle_store_create.restype = C.c_void_p
        self._lib.bvm_bundle_store_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_bundle_hot_reload.argtypes = [C.c_void_p, C.POINTER(BvmPolicyBundle)]
        self._lib.bvm_bundle_hot_reload.restype = C.c_int32
        self._lib.bvm_bundle_active_version.argtypes = [C.c_void_p]
        self._lib.bvm_bundle_active_version.restype = C.c_uint64
        self._lib.bvm_bundle_store_exec.argtypes = [
            C.c_void_p, C.POINTER(BvmRequestCtx), C.c_uint32, C.POINTER(BvmExecResult),
        ]
        self._lib.bvm_bundle_store_exec.restype = C.c_int32
        self._store = self._lib.bvm_bundle_store_create(_u8_buf(trusted_pk))

    def sign(self, prog: BvmProgram, bundle_version: int, issued_epoch: int,
             tenant_id: str, sk: bytes) -> BvmPolicyBundle:
        b = BvmPolicyBundle()
        st = self._lib.bvm_bundle_sign(
            C.byref(prog), bundle_version, issued_epoch,
            tenant_id.encode("utf-8"), _u8_buf(sk), C.byref(b),
        )
        if st != BVM_OK:
            raise ValueError(f"bundle sign failed: {st}")
        return b

    def hot_reload(self, bundle: BvmPolicyBundle) -> int:
        return int(self._lib.bvm_bundle_hot_reload(self._store, C.byref(bundle)))

    def active_version(self) -> int:
        return int(self._lib.bvm_bundle_active_version(self._store))

    def execute(self, tool: str, role: str = "user", path: str = "/",
                amount: float = 0.0, taint_level: int = 0, max_fuel: int = 256) -> dict:
        ctx = BvmRequestCtx(tool.encode(), role.encode(), path.encode(), float(amount), int(taint_level))
        res = BvmExecResult()
        st = self._lib.bvm_bundle_store_exec(self._store, C.byref(ctx), max_fuel, C.byref(res))
        return {"status": st, "verdict": res.verdict, "fuel_used": res.fuel_used}

    def close(self) -> None:
        if self._store:
            self._lib.bvm_bundle_store_destroy(self._store)
            self._store = None

    def __del__(self) -> None:
        self.close()


class PolicyProver:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_prover_analyze_dsl.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(BvmProofReport)]
        self._lib.bvm_prover_analyze_dsl.restype = C.c_int32
        self._lib.bvm_prover_diff_dsl.argtypes = [
            C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t, C.POINTER(BvmDiffProof),
        ]
        self._lib.bvm_prover_diff_dsl.restype = C.c_int32

    def analyze(self, dsl: str) -> dict:
        raw = dsl.encode("utf-8")
        rep = BvmProofReport()
        st = self._lib.bvm_prover_analyze_dsl(raw, len(raw), C.byref(rep))
        return {"status": st, "rule_count": rep.rule_count,
                "conflict_count": rep.conflict_count, "shadowed_count": rep.shadowed_count}

    def diff(self, dsl_a: str, dsl_b: str) -> dict:
        ra, rb = dsl_a.encode("utf-8"), dsl_b.encode("utf-8")
        dp = BvmDiffProof()
        st = self._lib.bvm_prover_diff_dsl(ra, len(ra), rb, len(rb), C.byref(dp))
        return {"status": st, "relation": dp.relation,
                "widened_count": dp.widened_count, "tightened_count": dp.tightened_count}


class IFCTaintEngine:
    def __init__(self, declass_pk: bytes | None = None) -> None:
        self._lib = load_lib()
        self._lib.bvm_ifc_create.argtypes = [C.c_void_p]
        self._lib.bvm_ifc_create.restype = C.c_void_p
        self._lib.bvm_ifc_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_ifc_label_node.argtypes = [C.c_void_p, C.c_uint64, C.c_uint32, C.c_char_p]
        self._lib.bvm_ifc_label_node.restype = C.c_int32
        self._lib.bvm_ifc_add_edge.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64]
        self._lib.bvm_ifc_add_edge.restype = C.c_int32
        self._lib.bvm_ifc_check_sink.argtypes = [
            C.c_void_p, C.c_uint64, C.c_uint32, C.c_uint32, C.c_int,
        ]
        self._lib.bvm_ifc_check_sink.restype = C.c_int32
        pk_buf = _u8_buf(declass_pk) if declass_pk else None
        self._eng = self._lib.bvm_ifc_create(pk_buf)

    def label(self, node_id: int, label: int, tag: str = "") -> int:
        return int(self._lib.bvm_ifc_label_node(self._eng, node_id, label, tag.encode()))

    def add_edge(self, src_id: int, dst_id: int) -> int:
        return int(self._lib.bvm_ifc_add_edge(self._eng, src_id, dst_id))

    def check_sink(self, node_id: int, sink_kind: int, max_conf: int = 1,
                   allow_untrusted: bool = False) -> int:
        return int(self._lib.bvm_ifc_check_sink(
            self._eng, node_id, sink_kind, max_conf, 1 if allow_untrusted else 0,
        ))

    def close(self) -> None:
        if self._eng:
            self._lib.bvm_ifc_destroy(self._eng)
            self._eng = None

    def __del__(self) -> None:
        self.close()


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
