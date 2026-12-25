"""Security & firewall subsystem wrappers over libbastion_vm."""

import ctypes as C
from .abi import (
    BVM_OK,
    BvmDiffProof,
    BvmExecResult,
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


from .firewall import AnomalyGuard, CanaryKillSwitch, EncryptedVault, InjectionGuard

__all__ = [
    "BastionVM",
    "PolicyBundle",
    "PolicyProver",
    "IFCTaintEngine",
    "InjectionGuard",
    "EncryptedVault",
    "CanaryKillSwitch",
    "AnomalyGuard",
]
