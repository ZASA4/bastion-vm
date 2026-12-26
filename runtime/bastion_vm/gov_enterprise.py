"""High-level Phase 4 Python wrappers over libbastion_vm (v1.0.0)."""

import ctypes as C

from .abi import BVM_OK, BvmExecResult, BvmProgram, BvmRequestCtx
from .abi_phase4 import (
    BVM_HYBRID_SIG_BYTES,
    BVM_HYBRID_SIG_PK_BYTES,
    BVM_HYBRID_SIG_SK_BYTES,
    BVM_MLDSA65_PK_BYTES,
    BVM_MLDSA65_SIG_BYTES,
    BVM_MLDSA65_SK_BYTES,
    BvmAstResult,
    BvmDecimal,
    BvmDeepResult,
    BvmEnclaveBuf,
    BvmI18nResult,
    BvmZkCommitment,
    BvmZkRangeProof,
    bind_phase4,
)

_LIB4 = bind_phase4()


class AesGcm:
    @staticmethod
    def has_hw() -> bool:
        return bool(_LIB4.bvm_aes256_gcm_has_hw())

    @staticmethod
    def encrypt(key: bytes, iv: bytes, pt: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        ct = C.create_string_buffer(max(1, len(pt)))
        tag = (C.c_uint8 * 16)()
        rc = _LIB4.bvm_aes256_gcm_encrypt(key, iv, aad or None, len(aad), pt or None, len(pt), ct, tag)
        if rc != BVM_OK:
            raise RuntimeError(f"aes_gcm encrypt failed: {rc}")
        return ct.raw[:len(pt)], bytes(tag)

    @staticmethod
    def decrypt(key: bytes, iv: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        pt = C.create_string_buffer(max(1, len(ct)))
        rc = _LIB4.bvm_aes256_gcm_decrypt(key, iv, aad or None, len(aad), ct or None, len(ct), tag, pt)
        if rc != BVM_OK:
            raise ValueError(f"aes_gcm auth failed: {rc}")
        return pt.raw[:len(ct)]


class MlDsa65:
    @staticmethod
    def keygen_derand(seed: bytes) -> tuple[bytes, bytes]:
        pk = (C.c_uint8 * BVM_MLDSA65_PK_BYTES)()
        sk = (C.c_uint8 * BVM_MLDSA65_SK_BYTES)()
        if _LIB4.bvm_mldsa65_keygen_derand(seed, pk, sk) != BVM_OK:
            raise RuntimeError("mldsa65 keygen failed")
        return bytes(pk), bytes(sk)

    @staticmethod
    def sign_derand(msg: bytes, sk: bytes, rnd: bytes = b"\x00" * 32) -> bytes:
        sig = (C.c_uint8 * BVM_MLDSA65_SIG_BYTES)()
        if _LIB4.bvm_mldsa65_sign_derand(msg, len(msg), sk, rnd, sig) != BVM_OK:
            raise RuntimeError("mldsa65 sign failed")
        return bytes(sig)

    @staticmethod
    def verify(msg: bytes, pk: bytes, sig: bytes) -> bool:
        return _LIB4.bvm_mldsa65_verify(msg, len(msg), pk, sig) == BVM_OK

    @staticmethod
    def hybrid_keygen_derand(ed_seed: bytes, pq_seed: bytes) -> tuple[bytes, bytes]:
        pk = (C.c_uint8 * BVM_HYBRID_SIG_PK_BYTES)()
        sk = (C.c_uint8 * BVM_HYBRID_SIG_SK_BYTES)()
        if _LIB4.bvm_hybrid_sig_keygen_derand(ed_seed, pq_seed, pk, sk) != BVM_OK:
            raise RuntimeError("hybrid keygen failed")
        return bytes(pk), bytes(sk)

    @staticmethod
    def hybrid_sign(msg: bytes, sk: bytes) -> bytes:
        sig = (C.c_uint8 * BVM_HYBRID_SIG_BYTES)()
        if _LIB4.bvm_hybrid_sig_sign(msg, len(msg), sk, sig) != BVM_OK:
            raise RuntimeError("hybrid sign failed")
        return bytes(sig)

    @staticmethod
    def hybrid_verify(msg: bytes, pk: bytes, sig: bytes) -> bool:
        return _LIB4.bvm_hybrid_sig_verify(msg, len(msg), pk, sig) == BVM_OK


class ZkRangeProof:
    @staticmethod
    def commit(value: int, blinding: bytes) -> BvmZkCommitment:
        out = BvmZkCommitment()
        if _LIB4.bvm_zk_commit(value, blinding, C.byref(out)) != BVM_OK:
            raise RuntimeError("zk commit failed")
        return out

    @staticmethod
    def prove(value: int, max_limit: int, blinding: bytes, ctx: bytes, seed: bytes) -> BvmZkRangeProof:
        proof = BvmZkRangeProof()
        rc = _LIB4.bvm_zk_prove_range(value, max_limit, blinding, ctx, len(ctx), seed, C.byref(proof))
        if rc != BVM_OK:
            raise ValueError(f"zk prove rejected: {rc}")
        return proof

    @staticmethod
    def verify(commit: BvmZkCommitment, max_limit: int, ctx: bytes, proof: BvmZkRangeProof) -> bool:
        return _LIB4.bvm_zk_verify_range(C.byref(commit), max_limit, ctx, len(ctx), C.byref(proof)) == BVM_OK


class EnclaveMem:
    def __init__(self, size: int):
        self._buf = BvmEnclaveBuf()
        if _LIB4.bvm_enclave_alloc(size, C.byref(self._buf)) != BVM_OK:
            raise RuntimeError("enclave alloc failed")

    def verify(self) -> bool:
        return _LIB4.bvm_enclave_verify(C.byref(self._buf)) == BVM_OK

    def close(self) -> None:
        if self._buf.ptr:
            _LIB4.bvm_enclave_free(C.byref(self._buf))


class FixedDecimal:
    @staticmethod
    def parse(s: str) -> BvmDecimal:
        b = s.encode()
        out = BvmDecimal()
        if _LIB4.bvm_dec_parse(b, len(b), C.byref(out)) != BVM_OK:
            raise ValueError(f"bad decimal: {s}")
        return out

    @staticmethod
    def format(d: BvmDecimal) -> str:
        buf = C.create_string_buffer(64)
        ol = C.c_size_t(0)
        _LIB4.bvm_dec_format(C.byref(d), buf, 64, C.byref(ol))
        return buf.value.decode()

    @staticmethod
    def add(a: BvmDecimal, b: BvmDecimal) -> BvmDecimal:
        out = BvmDecimal()
        if _LIB4.bvm_dec_add(C.byref(a), C.byref(b), C.byref(out)) != BVM_OK:
            raise OverflowError("decimal overflow")
        return out


class JitVM:
    def __init__(self, dsl: str):
        prog = BvmProgram()
        b = dsl.encode()
        if _LIB4.bvm_compile(b, len(b), C.byref(prog)) != BVM_OK:
            raise ValueError("compile failed")
        self._handle = C.c_void_p()
        if _LIB4.bvm_jit_compile(C.byref(prog), C.byref(self._handle)) != BVM_OK:
            raise RuntimeError("jit compile failed")

    def is_native(self) -> bool:
        return bool(_LIB4.bvm_jit_is_native(self._handle))

    def eval(self, tool: str, role: str = "agent", path: str = "/ws", amount: float = 0.0, taint: int = 0) -> int:
        ctx = BvmRequestCtx(tool.encode(), role.encode(), path.encode(), amount, taint)
        res = BvmExecResult()
        if _LIB4.bvm_jit_exec(self._handle, C.byref(ctx), 256, C.byref(res)) != BVM_OK:
            raise RuntimeError("jit exec failed")
        return int(res.verdict)

    def close(self) -> None:
        if self._handle:
            _LIB4.bvm_jit_free(self._handle)
            self._handle = C.c_void_p()


class AstGuard:
    @staticmethod
    def check_sql(sql: str) -> bool:
        b = sql.encode()
        r = BvmAstResult()
        _LIB4.bvm_sql_ast_check(b, len(b), C.byref(r))
        return bool(r.blocked)

    @staticmethod
    def check_shell(cmd: str, workspace: str = "/ws") -> bool:
        b = cmd.encode()
        r = BvmAstResult()
        _LIB4.bvm_shell_ast_check(b, len(b), workspace.encode(), C.byref(r))
        return bool(r.blocked)


class I18nDeepGuard:
    @staticmethod
    def scan_i18n(text: str) -> bool:
        b = text.encode("utf-8")
        r = BvmI18nResult()
        _LIB4.bvm_i18n_scan(b, len(b), C.byref(r))
        return bool(r.blocked)

    @staticmethod
    def deep_inspect(text: str) -> tuple[bool, int]:
        b = text.encode("utf-8")
        r = BvmDeepResult()
        _LIB4.bvm_deep_inspect_pii(b, len(b), C.byref(r))
        return bool(r.secret_found), int(r.decoded_layers)
