"""High-level Python wrappers for Phase 2 crypto, KMS, WAL, Cache, StreamVault & SIEM."""

import ctypes as C

from .abi import BVM_OK, load_lib
from .abi_phase2 import (
    BvmRegulatorBundle,
    BvmShamirShare,
    BvmSiemEvent,
    BvmWalStats,
    bind_phase2_abi,
)


def _lib():
    return bind_phase2_abi(load_lib())


class X25519:
    """RFC 7748 X25519 ECDH wrapper."""

    @staticmethod
    def pubkey(scalar: bytes) -> bytes:
        pk = (C.c_uint8 * 32)()
        st = _lib().bvm_x25519_pubkey(scalar, pk)
        if st != BVM_OK:
            raise ValueError(f"x25519_pubkey failed: {st}")
        return bytes(pk)

    @staticmethod
    def dh(scalar: bytes, peer_pk: bytes) -> bytes:
        out = (C.c_uint8 * 32)()
        st = _lib().bvm_x25519_scalarmult(scalar, peer_pk, out)
        if st != BVM_OK:
            raise ValueError(f"x25519_scalarmult failed: {st}")
        return bytes(out)


class BatchEd25519:
    """Simultaneous multi-scalar Ed25519 batch verifier."""

    @staticmethod
    def verify_batch(msgs, pks, sigs) -> int:
        k = len(msgs)
        mp = (C.c_void_p * k)()
        ml = (C.c_size_t * k)()
        pp = (C.c_void_p * k)()
        sp = (C.c_void_p * k)()
        bufs = []
        for i in range(k):
            mb = C.create_string_buffer(msgs[i], len(msgs[i]))
            pb = C.create_string_buffer(pks[i], 32)
            sb = C.create_string_buffer(sigs[i], 64)
            bufs.extend([mb, pb, sb])
            mp[i] = C.cast(mb, C.c_void_p)
            ml[i] = len(msgs[i])
            pp[i] = C.cast(pb, C.c_void_p)
            sp[i] = C.cast(sb, C.c_void_p)
        return _lib().bvm_ed25519_verify_batch(mp, ml, pp, sp, k)


class StreamVault:
    """Stateful overlap-window streaming secret redactor & restorer."""

    def __init__(self, master_key: bytes, session_id: str):
        self._lib = _lib()
        self._ptr = self._lib.bvm_stream_vault_create(master_key, session_id.encode())

    def close(self):
        if self._ptr:
            self._lib.bvm_stream_vault_destroy(self._ptr)
            self._ptr = None

    def redact_stream(self, chunks) -> str:
        out = bytearray()
        buf = C.create_string_buffer(8192)
        olen = C.c_size_t(0)
        for ch in chunks:
            b = ch.encode() if isinstance(ch, str) else ch
            self._lib.bvm_stream_vault_redact_chunk(self._ptr, b, len(b), buf, len(buf), C.byref(olen))
            out.extend(buf.raw[: olen.value])
        self._lib.bvm_stream_vault_redact_flush(self._ptr, buf, len(buf), C.byref(olen))
        out.extend(buf.raw[: olen.value])
        return out.decode()

    def restore_stream(self, chunks) -> str:
        out = bytearray()
        buf = C.create_string_buffer(8192)
        olen = C.c_size_t(0)
        for ch in chunks:
            b = ch.encode() if isinstance(ch, str) else ch
            self._lib.bvm_stream_vault_restore_chunk(self._ptr, b, len(b), buf, len(buf), C.byref(olen))
            out.extend(buf.raw[: olen.value])
        self._lib.bvm_stream_vault_restore_flush(self._ptr, buf, len(buf), C.byref(olen))
        out.extend(buf.raw[: olen.value])
        return out.decode()


class KMSKeyring:
    """Shamir GF(256) t-of-n sealed keyring with zero-downtime rotation & KRL."""

    def __init__(self):
        self._lib = _lib()
        self._ptr = self._lib.bvm_kms_create()

    def close(self):
        if self._ptr:
            self._lib.bvm_kms_destroy(self._ptr)
            self._ptr = None

    def init_shamir(self, root_secret: bytes, threshold: int, total: int, rng_seed: bytes):
        shares = (BvmShamirShare * total)()
        st = self._lib.bvm_kms_init_shamir(self._ptr, root_secret, threshold, total, rng_seed, shares)
        if st != BVM_OK:
            raise ValueError(f"kms_init_shamir failed: {st}")
        return list(shares)

    def is_sealed(self) -> bool:
        return self._lib.bvm_kms_is_sealed(self._ptr) == 1

    def seal(self) -> int:
        return self._lib.bvm_kms_seal(self._ptr)

    def unseal_share(self, share: BvmShamirShare) -> int:
        return self._lib.bvm_kms_unseal_share(self._ptr, C.byref(share))

    def rotate(self, kid: str) -> int:
        return self._lib.bvm_kms_rotate(self._ptr, kid.encode())

    def revoke(self, kid: str) -> int:
        return self._lib.bvm_kms_revoke(self._ptr, kid.encode())

    def sign(self, msg: bytes):
        kid = C.create_string_buffer(16)
        sig = (C.c_uint8 * 64)()
        st = self._lib.bvm_kms_sign(self._ptr, msg, len(msg), kid, sig)
        return st, kid.value.decode(), bytes(sig)

    def verify(self, kid: str, msg: bytes, sig: bytes) -> int:
        return self._lib.bvm_kms_verify(self._ptr, kid.encode(), msg, len(msg), sig)


class EncryptedWAL:
    """Crash-safe ChaCha20-Poly1305 WAL with RFC 6962 consistency bundles."""

    def __init__(self, path: str, master_key: bytes):
        self._lib = _lib()
        self._ptr = self._lib.bvm_wal_open(path.encode(), master_key)

    def close(self):
        if self._ptr:
            self._lib.bvm_wal_close(self._ptr)
            self._ptr = None

    def append(self, payload: bytes):
        seq = C.c_uint64(0)
        root = (C.c_uint8 * 32)()
        st = self._lib.bvm_wal_append(self._ptr, payload, len(payload), C.byref(seq), root)
        return st, seq.value, bytes(root)

    def recover(self) -> tuple:
        stats = BvmWalStats()
        st = self._lib.bvm_wal_recover(self._ptr, C.byref(stats))
        return st, stats.recovered_count, stats.truncated_tail_bytes, bytes(stats.merkle_root)

    def export_bundle(self, m: int, n: int, sk: bytes):
        bnd = BvmRegulatorBundle()
        st = self._lib.bvm_wal_export_bundle(self._ptr, m, n, sk, C.byref(bnd))
        return st, bnd

    def verify_bundle(self, bnd: BvmRegulatorBundle, pk: bytes) -> int:
        return self._lib.bvm_wal_verify_bundle(C.byref(bnd), pk)


class IdempotencyCache:
    """Idempotency replay guard + tenant-isolated encrypted response cache."""

    def __init__(self, master_key: bytes, policy_hash: bytes):
        self._lib = _lib()
        self._ptr = self._lib.bvm_cache_create(master_key, policy_hash)

    def close(self):
        if self._ptr:
            self._lib.bvm_cache_destroy(self._ptr)
            self._ptr = None

    def set_policy_hash(self, policy_hash: bytes) -> int:
        return self._lib.bvm_cache_set_policy_hash(self._ptr, policy_hash)

    def check_idemp(self, tenant: str, key: str, payload: bytes, now: int):
        state, verdict = C.c_uint8(0), C.c_uint8(0)
        st = self._lib.bvm_idemp_check(
            self._ptr, tenant.encode(), key.encode(), payload, len(payload), now,
            C.byref(state), C.byref(verdict),
        )
        return st, state.value, verdict.value

    def commit_idemp(self, tenant: str, key: str, payload: bytes, now: int, ttl: int, verdict: int) -> int:
        return self._lib.bvm_idemp_commit(
            self._ptr, tenant.encode(), key.encode(), payload, len(payload), now, ttl, verdict
        )

    def put_response(self, tenant: str, prompt: bytes, resp: bytes, now: int, ttl: int) -> int:
        return self._lib.bvm_resp_cache_put(
            self._ptr, tenant.encode(), prompt, len(prompt), resp, len(resp), now, ttl
        )

    def get_response(self, tenant: str, prompt: bytes, now: int):
        buf = C.create_string_buffer(8192)
        olen = C.c_size_t(0)
        st = self._lib.bvm_resp_cache_get(
            self._ptr, tenant.encode(), prompt, len(prompt), now, buf, len(buf), C.byref(olen)
        )
        return st, buf.raw[: olen.value]


class SIEMExporter:
    """RFC 5424/CEF, OpenTelemetry OTLP-JSON & HMAC webhook signer."""

    @staticmethod
    def format_cef(ts: int, sev: int, verdict: int, tenant: str, eid: str, rule: str, tool: str, msg: str) -> str:
        ev = BvmSiemEvent(
            timestamp_epoch=ts, severity=sev, verdict=verdict,
            tenant=tenant.encode()[:47], event_id=eid.encode()[:47],
            rule=rule.encode()[:63], tool=tool.encode()[:47], message=msg.encode()[:255],
        )
        buf = C.create_string_buffer(2048)
        olen = C.c_size_t(0)
        _lib().bvm_siem_format_cef_rfc5424(C.byref(ev), buf, len(buf), C.byref(olen))
        return buf.raw[: olen.value].decode()

    @staticmethod
    def format_otlp(ts: int, sev: int, verdict: int, tenant: str, eid: str, rule: str, tool: str, msg: str) -> str:
        ev = BvmSiemEvent(
            timestamp_epoch=ts, severity=sev, verdict=verdict,
            tenant=tenant.encode()[:47], event_id=eid.encode()[:47],
            rule=rule.encode()[:63], tool=tool.encode()[:47], message=msg.encode()[:255],
        )
        buf = C.create_string_buffer(2048)
        olen = C.c_size_t(0)
        _lib().bvm_siem_format_otlp_json(C.byref(ev), buf, len(buf), C.byref(olen))
        return buf.raw[: olen.value].decode()

    @staticmethod
    def sign_webhook(secret: bytes, body: bytes) -> str:
        hdr = C.create_string_buffer(80)
        _lib().bvm_siem_sign_webhook(secret, body, len(body), hdr)
        return hdr.value.decode()
