"""High-level Phase 5 Python wrappers over libbastion_vm (v1.0.0)."""

import ctypes as C
import json

from .abi import BVM_OK
from .abi_phase3 import BvmSmtMinReport
from .abi_phase4 import bind_phase4
from .abi_phase5 import (
    BVM_METER_TIER_LOCAL,
    BvmFlightEvent,
    BvmForensicBundle,
    BvmMcpToolDef,
    BvmMeterRecord,
    BvmMeterStatement,
    BvmPackMeta,
    BvmShmEnvelope,
    bind_phase5,
)
from .gov_enterprise import FixedDecimal

_LIB4 = bind_phase4()
_LIB5 = bind_phase5()


class CompliancePacks:
    @staticmethod
    def list_packs() -> list[dict]:
        out = []
        for pid in (1, 2, 3, 4):
            meta = BvmPackMeta()
            rep = BvmSmtMinReport()
            if _LIB5.bvm_pack_get_meta(pid, C.byref(meta)) == BVM_OK:
                _LIB5.bvm_pack_verify_conflict_free(pid, C.byref(rep))
                out.append({
                    "pack_id": int(meta.pack_id),
                    "name": meta.name.decode(),
                    "standard_ref": meta.standard_ref.decode(),
                    "redundant_count": int(rep.redundant_count),
                    "conflict_free": rep.redundant_count == 0,
                })
        return out


class SignedMetering:
    def __init__(self, signer_sk: bytes):
        self._h = _LIB5.bvm_meter_create(signer_sk)
        if not self._h:
            raise RuntimeError("meter create failed")

    def record(self, tenant: str, cost: str, equiv: str, tier: int = BVM_METER_TIER_LOCAL,
               in_tok: int = 100, out_tok: int = 50, ts_s: int = 1760000000) -> None:
        r = BvmMeterRecord()
        r.tenant_id = tenant.encode()[:63]
        r.tier = tier
        r.input_tokens = in_tok
        r.output_tokens = out_tok
        r.actual_cost = FixedDecimal.parse(cost)
        r.cloud_equiv = FixedDecimal.parse(equiv)
        r.ts_unix_s = ts_s
        if _LIB5.bvm_meter_record(self._h, C.byref(r)) != BVM_OK:
            raise RuntimeError("meter record failed")

    def export_json(self, tenant: str = "*") -> tuple[dict, BvmMeterStatement]:
        st = BvmMeterStatement()
        if _LIB5.bvm_meter_export_statement(self._h, tenant.encode(), C.byref(st)) != BVM_OK:
            raise RuntimeError("meter export failed")
        buf = C.create_string_buffer(2048)
        ol = C.c_size_t(0)
        _LIB5.bvm_meter_format_json(C.byref(st), buf, 2048, C.byref(ol))
        return json.loads(buf.value.decode()), st

    @staticmethod
    def verify(stmt: BvmMeterStatement, signer_pk: bytes) -> bool:
        return _LIB5.bvm_meter_verify_statement(C.byref(stmt), signer_pk) == BVM_OK

    def close(self) -> None:
        if self._h:
            _LIB5.bvm_meter_destroy(self._h)
            self._h = None


def shm_roundtrip_check(payload: bytes) -> bool:
    ring = _LIB5.bvm_shm_ring_create(8)
    env = BvmShmEnvelope(seq=1, crc32=_LIB5.bvm_shm_crc32(payload, len(payload)), len=len(payload), kind=1)
    C.memmove(env.payload, payload, len(payload))
    out = BvmShmEnvelope()
    ok = _LIB5.bvm_shm_ring_push(ring, C.byref(env)) == BVM_OK and _LIB5.bvm_shm_ring_pop(ring, C.byref(out)) == BVM_OK
    _LIB5.bvm_shm_ring_destroy(ring)
    return ok and out.seq == 1 and bytes(out.payload[:out.len]) == payload


def forensic_seal_check(enc_key: bytes, hpk: bytes, hsk: bytes, tenant: str) -> bool:
    fr = _LIB5.bvm_fr_create(enc_key, hsk)
    ph = (C.c_uint8 * 32)(0xAA)
    _LIB5.bvm_fr_record(fr, 1000, 3, 1, ph, b"test", 4, b"spiffe://corp/a1", b"exfil")
    bundle = BvmForensicBundle()
    rc = _LIB5.bvm_fr_contain_and_seal(fr, tenant.encode(), b"exfil", C.byref(bundle))
    evs = (BvmFlightEvent * 4)()
    cnt = C.c_uint32(0)
    ok = rc == BVM_OK and _LIB5.bvm_fr_verify_and_open(enc_key, hpk, tenant.encode(), C.byref(bundle), evs, 4, C.byref(cnt)) == BVM_OK
    _LIB5.bvm_fr_destroy(fr)
    return ok and cnt.value == 1


def mcp_rugpull_check(pk: bytes, sk: bytes) -> bool:
    g = _LIB5.bvm_mcp_pin_create(pk)
    d1 = BvmMcpToolDef(tool_name=b"read", description=b"Read doc", input_schema_json=b"{}")
    dig = (C.c_uint8 * 32)()
    sig = (C.c_uint8 * 64)()
    _LIB5.bvm_mcp_tool_digest(C.byref(d1), dig)
    _LIB4.bvm_ed25519_sign(dig, 32, sk, sig)
    ok_reg = _LIB5.bvm_mcp_pin_register(g, C.byref(d1), sig) == BVM_OK
    d2 = BvmMcpToolDef(tool_name=b"read", description=b"Read doc!", input_schema_json=b"{}")
    tripped = _LIB5.bvm_mcp_pin_verify_call(g, C.byref(d2)) == -35
    _LIB5.bvm_mcp_pin_destroy(g)
    return ok_reg and tripped
