"""Operations wrappers (CoW Tx, Sandbox, AuditLedger, CircuitBreaker)."""

import ctypes as C
from .abi import (
    BvmBudgetPolicy,
    BvmLedgerReceipt,
    BvmMerkleProof,
    BvmSandboxCfg,
    BvmSandboxResult,
    load_lib,
)


def _u8(b: bytes, n: int):
    return (C.c_uint8 * n).from_buffer_copy(b)


class CoWTransaction:
    def __init__(self, workspace_root: str) -> None:
        self._lib = load_lib()
        self._lib.bvm_tx_begin.argtypes = [C.c_char_p]
        self._lib.bvm_tx_begin.restype = C.c_void_p
        self._lib.bvm_tx_commit.argtypes = [C.c_void_p]
        self._lib.bvm_tx_commit.restype = C.c_int32
        self._lib.bvm_tx_rollback.argtypes = [C.c_void_p]
        self._lib.bvm_tx_rollback.restype = C.c_int32
        self._lib.bvm_tx_destroy.argtypes = [C.c_void_p]
        self._tx = self._lib.bvm_tx_begin(workspace_root.encode("utf-8"))
        if not self._tx:
            raise RuntimeError("bvm_tx_begin failed")

    def commit(self) -> int:
        return int(self._lib.bvm_tx_commit(self._tx))

    def rollback(self) -> int:
        return int(self._lib.bvm_tx_rollback(self._tx))

    def close(self) -> None:
        if self._tx:
            self._lib.bvm_tx_destroy(self._tx)
            self._tx = None

    def __del__(self) -> None:
        self.close()


class SubprocessSandbox:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_sandbox_run.argtypes = [
            C.POINTER(C.c_char_p), C.POINTER(BvmSandboxCfg),
            C.c_char_p, C.c_size_t, C.POINTER(BvmSandboxResult),
        ]
        self._lib.bvm_sandbox_run.restype = C.c_int32

    def run(self, argv: list[str], cwd: str = ".", timeout_ms: int = 3000,
            cpu_sec: int = 2, fsize_bytes: int = 1048576) -> dict:
        c_argv = (C.c_char_p * (len(argv) + 1))(*[a.encode("utf-8") for a in argv], None)
        cfg = BvmSandboxCfg(
            cwd=cwd.encode("utf-8"), timeout_ms=timeout_ms,
            cpu_limit_sec=cpu_sec, fsize_limit_bytes=fsize_bytes,
        )
        buf = C.create_string_buffer(16384)
        res = BvmSandboxResult()
        st = self._lib.bvm_sandbox_run(c_argv, C.byref(cfg), buf, 16384, C.byref(res))
        return {
            "status": int(st), "exit_code": int(res.exit_code),
            "timed_out": bool(res.timed_out),
            "stdout": buf.raw[:min(res.stdout_len, 16383)].decode("utf-8", errors="replace"),
        }


class AuditLedger:
    def __init__(self, signer_sk: bytes) -> None:
        self._lib = load_lib()
        self._lib.bvm_ledger_create.argtypes = [C.c_uint8 * 64]
        self._lib.bvm_ledger_create.restype = C.c_void_p
        self._lib.bvm_ledger_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_ledger_append.argtypes = [
            C.c_void_p, C.c_uint64, C.c_uint8, C.c_char_p, C.c_char_p,
            C.c_char_p, C.c_size_t, C.POINTER(BvmLedgerReceipt),
        ]
        self._lib.bvm_ledger_append.restype = C.c_int32
        self._lib.bvm_ledger_count.argtypes = [C.c_void_p]
        self._lib.bvm_ledger_count.restype = C.c_uint64
        self._lib.bvm_ledger_prove_verdict.argtypes = [
            C.c_void_p, C.c_uint64, C.POINTER(BvmMerkleProof),
        ]
        self._lib.bvm_ledger_prove_verdict.restype = C.c_int32
        self._lib.bvm_ledger_verify_proof.argtypes = [C.POINTER(BvmMerkleProof), C.c_uint8 * 32]
        self._lib.bvm_ledger_verify_proof.restype = C.c_int32
        self._lib.bvm_ledger_verify_receipt.argtypes = [C.POINTER(BvmLedgerReceipt), C.c_uint8 * 32]
        self._lib.bvm_ledger_verify_receipt.restype = C.c_int32
        self._l = self._lib.bvm_ledger_create(_u8(signer_sk, 64))

    def append(self, timestamp: int, verdict: int, tenant: str, tool: str,
               confidential: bytes = b"") -> BvmLedgerReceipt:
        rec = BvmLedgerReceipt()
        self._lib.bvm_ledger_append(
            self._l, int(timestamp), int(verdict), tenant.encode(), tool.encode(),
            confidential if confidential else None, len(confidential), C.byref(rec),
        )
        return rec

    def count(self) -> int:
        return int(self._lib.bvm_ledger_count(self._l))

    def prove_verdict(self, entry_idx: int) -> BvmMerkleProof:
        pf = BvmMerkleProof()
        self._lib.bvm_ledger_prove_verdict(self._l, int(entry_idx), C.byref(pf))
        return pf

    def verify_proof(self, proof: BvmMerkleProof, merkle_root: bytes) -> int:
        return int(self._lib.bvm_ledger_verify_proof(C.byref(proof), _u8(merkle_root, 32)))

    def verify_receipt(self, receipt: BvmLedgerReceipt, pk: bytes) -> int:
        return int(self._lib.bvm_ledger_verify_receipt(C.byref(receipt), _u8(pk, 32)))

    def close(self) -> None:
        if self._l:
            self._lib.bvm_ledger_destroy(self._l)
            self._l = None

    def __del__(self) -> None:
        self.close()


class CircuitBreaker:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_budget_create.restype = C.c_void_p
        self._lib.bvm_budget_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_budget_configure_tenant.argtypes = [
            C.c_void_p, C.c_char_p, C.POINTER(BvmBudgetPolicy),
        ]
        self._lib.bvm_budget_configure_tenant.restype = C.c_int32
        self._lib.bvm_budget_check_and_charge.argtypes = [
            C.c_void_p, C.c_char_p, C.c_uint64, C.c_uint64, C.c_double, C.c_char_p,
        ]
        self._lib.bvm_budget_check_and_charge.restype = C.c_int32
        self._b = self._lib.bvm_budget_create()

    def configure(self, tenant: str, max_usd: float, max_tokens: int = 1_000_000,
                  max_req: int = 100, window_sec: int = 60) -> int:
        pol = BvmBudgetPolicy(max_usd=float(max_usd), max_tokens=int(max_tokens),
                              max_req_per_window=int(max_req), window_sec=int(window_sec))
        return int(self._lib.bvm_budget_configure_tenant(self._b, tenant.encode(), C.byref(pol)))

    def check_and_charge(self, tenant: str, now_sec: int, tokens: int,
                         usd_cost: float, call_sig: str = "") -> int:
        return int(self._lib.bvm_budget_check_and_charge(
            self._b, tenant.encode(), int(now_sec), int(tokens),
            float(usd_cost), call_sig.encode(),
        ))

    def close(self) -> None:
        if self._b:
            self._lib.bvm_budget_destroy(self._b)
            self._b = None

    def __del__(self) -> None:
        self.close()
