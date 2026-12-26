//! Zero-dependency Rust FFI binding for bastion-vm (v1.0.0, pure C11 ABI).

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};

pub const BVM_OK: i32 = 0;
pub const BVM_ERR_SEALED: i32 = -28;
pub const BVM_ERR_REVOKED: i32 = -29;
pub const BVM_ERR_TEMPORAL: i32 = -30;
pub const BVM_ERR_SCHEMA: i32 = -31;
pub const BVM_ERR_SSRF: i32 = -32;
pub const BVM_ERR_REPLAY_CONFLICT: i32 = -33;
pub const BVM_ERR_POST_FAILED: i32 = -34;
pub const BVM_ERR_MCP_RUGPULL: i32 = -35;
pub const BVM_ERR_QUEUE_FULL: i32 = -36;
pub const BVM_PACK_PCI_DSS_4: u32 = 1;
pub const BVM_PACK_HIPAA: u32 = 2;
pub const BVM_PACK_DEFENSE_CNSA2: u32 = 3;
pub const BVM_PACK_EU_AI_ACT: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BvmDecimal { pub hi: i64, pub lo: u64 }

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BvmAstResult {
    pub blocked: u8,
    pub flags: u32,
    pub token_count: u32,
    pub stmt_count: u32,
    pub reason: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BvmSsrfPolicy {
    pub require_https: u8,
    pub allowlist_mode: u8,
    pub deny_count: u8,
    pub allow_count: u8,
    pub deny_domains: [[u8; 64]; 16],
    pub allow_domains: [[u8; 64]; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BvmShamirShare {
    pub index: u8,
    pub value: [u8; 32],
}

extern "C" {
    pub fn bvm_version() -> *const c_char;
    pub fn bvm_abi_version() -> u32;
    pub fn bvm_platform_caps() -> u32;
    pub fn bvm_status_str(status: i32) -> *const c_char;
    pub fn bvm_sha256(data: *const u8, len: usize, out: *mut u8) -> i32;
    pub fn bvm_sha3_256(data: *const u8, len: usize, out: *mut u8) -> i32;
    pub fn bvm_mlkem768_keygen(pk: *mut u8, sk: *mut u8) -> i32;
    pub fn bvm_post_binary_digest(out: *mut u8) -> i32;
    pub fn bvm_dlp_shannon_entropy(token: *const c_char, len: usize) -> f64;
    pub fn bvm_ed25519_keypair(seed: *const u8, pk: *mut u8, sk: *mut u8) -> i32;
    pub fn bvm_ed25519_sign(msg: *const u8, msg_len: usize, sk: *const u8, sig: *mut u8) -> i32;
    pub fn bvm_ed25519_verify(msg: *const u8, msg_len: usize, pk: *const u8, sig: *const u8) -> i32;
    pub fn bvm_x25519_pubkey(scalar: *const u8, pk: *mut u8) -> i32;
    pub fn bvm_x25519_scalarmult(scalar: *const u8, u: *const u8, out: *mut u8) -> i32;
    pub fn bvm_hkdf_extract(salt: *const u8, salt_len: usize, ikm: *const u8, ikm_len: usize, prk: *mut u8) -> i32;
    pub fn bvm_shamir_split(secret: *const u8, t: u8, n: u8, seed: *const u8, out: *mut BvmShamirShare) -> i32;
    pub fn bvm_shamir_combine(shares: *const BvmShamirShare, count: u8, out: *mut u8) -> i32;
    pub fn bvm_ssrf_policy_init(pol: *mut BvmSsrfPolicy, require_https: c_int);
    pub fn bvm_ssrf_check(pol: *const BvmSsrfPolicy, url: *const c_char, url_len: usize) -> i32;
    pub fn bvm_kms_create() -> *mut c_void;
    pub fn bvm_kms_destroy(kms: *mut c_void);
    pub fn bvm_wal_open(path: *const c_char, master_key: *const u8) -> *mut c_void;
    pub fn bvm_wal_close(wal: *mut c_void);
    pub fn bvm_aes256_gcm_has_hw() -> c_int;
    pub fn bvm_aes256_gcm_encrypt(
        key: *const u8, iv: *const u8, aad: *const u8, aad_len: usize,
        pt: *const u8, len: usize, ct: *mut u8, tag: *mut u8,
    ) -> i32;
    pub fn bvm_mldsa65_verify(msg: *const u8, msg_len: usize, pk: *const u8, sig: *const u8) -> i32;
    pub fn bvm_sql_ast_check(sql: *const c_char, len: usize, out: *mut BvmAstResult) -> i32;
    pub fn bvm_shell_ast_check(cmd: *const c_char, len: usize, ws: *const c_char, out: *mut BvmAstResult) -> i32;
    pub fn bvm_dec_parse(s: *const c_char, len: usize, out: *mut BvmDecimal) -> i32;
    pub fn bvm_shm_ring_create(cap_pow2: usize) -> *mut c_void;
    pub fn bvm_shm_ring_destroy(r: *mut c_void);
    pub fn bvm_mcp_pin_create(trusted_pk: *const u8) -> *mut c_void;
    pub fn bvm_mcp_pin_destroy(g: *mut c_void);
    pub fn bvm_x509_parse_der(der: *const u8, der_len: usize, out_cert: *mut c_void) -> i32;
    pub fn bvm_frost_dkg_deal(
        dealer_id: u8, t: u8, n: u8, seed: *const u8,
        out_commit: *mut c_void, out_shares: *mut c_void,
    ) -> i32;
    pub fn bvm_verify_bytecode(prog: *const c_void, out_report: *mut c_void) -> i32;
    pub fn bvm_export_smtlib2(
        base_prog: *const c_void, cand_prog: *const c_void,
        out_buf: *mut c_char, out_cap: usize, out_len: *mut usize,
    ) -> i32;
    pub fn bvm_multimodal_scan(data: *const u8, len: usize, out: *mut c_void) -> i32;
    pub fn bvm_model_scan_pickle(data: *const u8, len: usize, out: *mut c_void) -> i32;
    pub fn bvm_model_scan_gguf(data: *const u8, len: usize, out: *mut c_void) -> i32;
    pub fn bvm_grpc_frame_encode(
        compressed: u8, payload: *const u8, len: usize,
        out: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;
    pub fn bvm_grpc_inspect_extproc(
        master_key: *const u8, tenant_id: *const c_char,
        grpc_frame: *const u8, frame_len: usize,
        out_dec: *mut c_void, out_resp_frame: *mut u8,
        resp_cap: usize, out_resp_len: *mut usize,
    ) -> i32;
    pub fn bvm_hsm_open(pin_seed: *const u8, out_sess: *mut *mut c_void) -> i32;
    pub fn bvm_hsm_generate_key(
        sess: *mut c_void, key_id: u32, usage_flags: u32, out_pub_pk: *mut u8,
    ) -> i32;
    pub fn bvm_hsm_rewrap_dek(
        sess: *mut c_void, old_wrapped: *const c_void, new_kek_id: u32,
        new_nonce: *const u8, out_new_wrapped: *mut c_void,
    ) -> i32;
    pub fn bvm_hsm_close(sess: *mut c_void);
}

pub fn version() -> &'static str {
    unsafe { CStr::from_ptr(bvm_version()).to_str().unwrap_or("unknown") }
}

pub fn check_ssrf(url: &str, require_https: bool) -> i32 {
    let mut pol = BvmSsrfPolicy {
        require_https: 0,
        allowlist_mode: 0,
        deny_count: 0,
        allow_count: 0,
        deny_domains: [[0; 64]; 16],
        allow_domains: [[0; 64]; 16],
    };
    let c_url = CString::new(url).unwrap_or_default();
    unsafe {
        bvm_ssrf_policy_init(&mut pol, if require_https { 1 } else { 0 });
        bvm_ssrf_check(&pol, c_url.as_ptr(), url.len())
    }
}
