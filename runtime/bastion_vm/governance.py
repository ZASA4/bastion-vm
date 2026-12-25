"""Governance & crypto delegation wrappers over libbastion_vm."""

import ctypes as C
import hashlib
from .abi import (
    BVM_OK,
    BvmCapCaveat,
    BvmCapRequest,
    BvmCapToken,
    BvmLicenseKey,
    BvmLicensePayload,
    BvmProgram,
    BvmQuorumPolicy,
    BvmQuorumProposal,
    BvmQuorumSig,
    BvmRequestCtx,
    BvmShadowEvalOut,
    BvmShadowStats,
    load_lib,
)


def _u8(b: bytes, n: int):
    return (C.c_uint8 * n).from_buffer_copy(b)


def ed25519_keypair(seed: bytes) -> tuple[bytes, bytes]:
    lib = load_lib()
    lib.bvm_ed25519_keypair.argtypes = [C.c_uint8 * 32, C.c_uint8 * 32, C.c_uint8 * 64]
    lib.bvm_ed25519_keypair.restype = C.c_int32
    pk, sk = (C.c_uint8 * 32)(), (C.c_uint8 * 64)()
    st = lib.bvm_ed25519_keypair(_u8(seed, 32), pk, sk)
    if st != BVM_OK:
        raise ValueError(f"ed25519_keypair failed: {st}")
    return bytes(pk), bytes(sk)


class CapabilityTokens:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_cap_mint.argtypes = [
            C.POINTER(BvmCapCaveat), C.c_uint8 * 32, C.c_uint8 * 64, C.POINTER(BvmCapToken),
        ]
        self._lib.bvm_cap_mint.restype = C.c_int32
        self._lib.bvm_cap_attenuate.argtypes = [
            C.POINTER(BvmCapToken), C.POINTER(BvmCapCaveat), C.POINTER(BvmCapToken),
        ]
        self._lib.bvm_cap_attenuate.restype = C.c_int32
        self._lib.bvm_cap_verify.argtypes = [
            C.POINTER(BvmCapToken), C.c_uint8 * 32, C.POINTER(BvmCapRequest),
        ]
        self._lib.bvm_cap_verify.restype = C.c_int32

    @staticmethod
    def caveat(agent_id: str, tools: str, path_prefix: str, max_usd: float,
               expiry: int, no_network: bool = False) -> BvmCapCaveat:
        return BvmCapCaveat(
            agent_id=agent_id.encode(), allowed_tools=tools.encode(),
            path_prefix=path_prefix.encode(), max_usd=float(max_usd),
            expiry_epoch=int(expiry), no_network=1 if no_network else 0,
        )

    def mint(self, root_caveat: BvmCapCaveat, root_key: bytes, issuer_sk: bytes) -> BvmCapToken:
        tok = BvmCapToken()
        st = self._lib.bvm_cap_mint(C.byref(root_caveat), _u8(root_key, 32), _u8(issuer_sk, 64), C.byref(tok))
        if st != BVM_OK:
            raise ValueError(f"cap mint failed: {st}")
        return tok

    def attenuate(self, parent: BvmCapToken, next_cav: BvmCapCaveat) -> tuple[int, BvmCapToken]:
        out = BvmCapToken()
        st = self._lib.bvm_cap_attenuate(C.byref(parent), C.byref(next_cav), C.byref(out))
        return int(st), out

    def verify(self, tok: BvmCapToken, issuer_pk: bytes, agent_id: str, tool: str,
               path: str, usd: float, now_epoch: int, uses_network: bool = False) -> int:
        req = BvmCapRequest(
            agent_id=agent_id.encode(), tool=tool.encode(), path=path.encode(),
            usd_amount=float(usd), now_epoch=int(now_epoch),
            uses_network=1 if uses_network else 0,
        )
        return int(self._lib.bvm_cap_verify(C.byref(tok), _u8(issuer_pk, 32), C.byref(req)))


class QuorumMultisig:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_quorum_sign.argtypes = [
            C.POINTER(BvmQuorumProposal), C.c_uint8 * 64, C.POINTER(BvmQuorumSig),
        ]
        self._lib.bvm_quorum_sign.restype = C.c_int32
        self._lib.bvm_quorum_verify.argtypes = [
            C.POINTER(BvmQuorumPolicy), C.POINTER(BvmQuorumProposal),
            C.POINTER(BvmQuorumSig), C.c_uint32, C.c_uint64, C.POINTER(C.c_uint32),
        ]
        self._lib.bvm_quorum_verify.restype = C.c_int32

    @staticmethod
    def proposal(action_desc: str, nonce: int, expiry_epoch: int) -> BvmQuorumProposal:
        digest = hashlib.sha256(action_desc.encode("utf-8")).digest()
        return BvmQuorumProposal(action_sha256=_u8(digest, 32), nonce=nonce, expiry_epoch=expiry_epoch)

    @staticmethod
    def policy(threshold_m: int, pks: list[bytes]) -> BvmQuorumPolicy:
        pol = BvmQuorumPolicy(threshold_m=threshold_m, signer_count_n=len(pks))
        for i, pk in enumerate(pks):
            pol.signer_pks[i] = _u8(pk, 32)
        return pol

    def sign(self, prop: BvmQuorumProposal, sk: bytes) -> BvmQuorumSig:
        sig = BvmQuorumSig()
        self._lib.bvm_quorum_sign(C.byref(prop), _u8(sk, 64), C.byref(sig))
        return sig

    def verify(self, policy: BvmQuorumPolicy, prop: BvmQuorumProposal,
               sigs: list[BvmQuorumSig], now_epoch: int) -> tuple[int, int]:
        arr = (BvmQuorumSig * len(sigs))(*sigs)
        valid = C.c_uint32(0)
        st = self._lib.bvm_quorum_verify(
            C.byref(policy), C.byref(prop), arr, len(sigs), int(now_epoch), C.byref(valid),
        )
        return int(st), int(valid.value)


class ShadowReplay:
    def __init__(self, enforce_prog: BvmProgram, shadow_prog: BvmProgram) -> None:
        self._lib = load_lib()
        self._lib.bvm_shadow_create.argtypes = [C.POINTER(BvmProgram), C.POINTER(BvmProgram)]
        self._lib.bvm_shadow_create.restype = C.c_void_p
        self._lib.bvm_shadow_destroy.argtypes = [C.c_void_p]
        self._lib.bvm_shadow_eval.argtypes = [
            C.c_void_p, C.POINTER(BvmRequestCtx), C.c_uint32, C.POINTER(BvmShadowEvalOut),
        ]
        self._lib.bvm_shadow_eval.restype = C.c_int32
        self._lib.bvm_shadow_get_stats.argtypes = [C.c_void_p, C.POINTER(BvmShadowStats)]
        self._lib.bvm_shadow_get_stats.restype = C.c_int32
        self._s = self._lib.bvm_shadow_create(C.byref(enforce_prog), C.byref(shadow_prog))

    def eval(self, tool: str, role: str = "user", path: str = "/",
             amount: float = 0.0, taint_level: int = 0) -> dict:
        ctx = BvmRequestCtx(tool.encode(), role.encode(), path.encode(), float(amount), int(taint_level))
        out = BvmShadowEvalOut()
        st = self._lib.bvm_shadow_eval(self._s, C.byref(ctx), 256, C.byref(out))
        return {"status": st, "enforce": out.enforce_verdict,
                "shadow": out.shadow_verdict, "diverged": bool(out.diverged)}

    def stats(self) -> dict:
        st = BvmShadowStats()
        self._lib.bvm_shadow_get_stats(self._s, C.byref(st))
        return {"total": st.total_evals, "agreed": st.agreed, "would_block": st.would_block}

    def close(self) -> None:
        if self._s:
            self._lib.bvm_shadow_destroy(self._s)
            self._s = None

    def __del__(self) -> None:
        self.close()


class LicenseEngine:
    def __init__(self) -> None:
        self._lib = load_lib()
        self._lib.bvm_license_sign.argtypes = [
            C.POINTER(BvmLicensePayload), C.c_uint8 * 64, C.POINTER(BvmLicenseKey),
        ]
        self._lib.bvm_license_sign.restype = C.c_int32
        self._lib.bvm_license_verify.argtypes = [
            C.POINTER(BvmLicenseKey), C.c_uint8 * 32, C.c_uint64, C.c_uint32,
        ]
        self._lib.bvm_license_verify.restype = C.c_int32

    def sign(self, tier: int, max_tenants: int, feature_mask: int,
             issued: int, expiry: int, licensee: str, vendor_sk: bytes) -> BvmLicenseKey:
        pl = BvmLicensePayload(
            magic=0x4C494331, tier=tier, max_tenants=max_tenants,
            feature_mask=feature_mask, issued_epoch=issued, expiry_epoch=expiry,
            licensee=licensee.encode(),
        )
        lic = BvmLicenseKey()
        st = self._lib.bvm_license_sign(C.byref(pl), _u8(vendor_sk, 64), C.byref(lic))
        if st != BVM_OK:
            raise ValueError(f"license sign failed: {st}")
        return lic

    def verify(self, lic: BvmLicenseKey, vendor_pk: bytes, now_epoch: int, feature: int) -> int:
        return int(self._lib.bvm_license_verify(C.byref(lic), _u8(vendor_pk, 32), now_epoch, feature))
