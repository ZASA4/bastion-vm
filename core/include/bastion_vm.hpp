#ifndef BASTION_VM_HPP
#define BASTION_VM_HPP

#include "bastion_vm.h"

#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bvm {

inline std::string_view version() noexcept { return bvm_version(); }

class EnclaveBuffer {
 public:
  explicit EnclaveBuffer(size_t n) {
    if (bvm_enclave_alloc(n, &buf_) != BVM_OK) throw std::runtime_error("enclave_alloc failed");
  }
  ~EnclaveBuffer() { bvm_enclave_free(&buf_); }
  EnclaveBuffer(const EnclaveBuffer&) = delete;
  EnclaveBuffer& operator=(const EnclaveBuffer&) = delete;
  EnclaveBuffer(EnclaveBuffer&& o) noexcept : buf_(o.buf_) { o.buf_ = {}; }
  EnclaveBuffer& operator=(EnclaveBuffer&& o) noexcept {
    if (this != &o) { bvm_enclave_free(&buf_); buf_ = o.buf_; o.buf_ = {}; }
    return *this;
  }
  uint8_t* data() noexcept { return static_cast<uint8_t*>(buf_.ptr); }
  size_t size() const noexcept { return buf_.len; }
  bool intact() const noexcept { return bvm_enclave_verify(&buf_) == BVM_OK; }

 private:
  bvm_enclave_buf_t buf_{};
};

class JitPolicy {
 public:
  explicit JitPolicy(std::string_view dsl) {
    bvm_program_t prog{};
    if (bvm_compile(dsl.data(), dsl.size(), &prog) != BVM_OK) throw std::invalid_argument("bad dsl");
    if (bvm_jit_compile(&prog, &jit_) != BVM_OK) throw std::runtime_error("jit_compile failed");
  }
  ~JitPolicy() { bvm_jit_free(jit_); }
  JitPolicy(const JitPolicy&) = delete;
  JitPolicy& operator=(const JitPolicy&) = delete;
  JitPolicy(JitPolicy&& o) noexcept : jit_(std::exchange(o.jit_, nullptr)) {}
  bool is_native() const noexcept { return bvm_jit_is_native(jit_) != 0; }
  bvm_exec_result_t eval(const char* tool, const char* role = "agent",
                         const char* path = "/ws", double amount = 0.0, uint32_t taint = 0) const {
    bvm_request_ctx_t ctx{tool, role, path, amount, taint};
    bvm_exec_result_t res{};
    if (bvm_jit_exec(jit_, &ctx, 256, &res) != BVM_OK) throw std::runtime_error("jit_exec failed");
    return res;
  }

 private:
  bvm_jit_prog_t* jit_ = nullptr;
};

class MeterLedger {
 public:
  explicit MeterLedger(const uint8_t signer_sk[64]) : h_(bvm_meter_create(signer_sk)) {
    if (h_ == nullptr) throw std::runtime_error("meter_create failed");
  }
  ~MeterLedger() { bvm_meter_destroy(h_); }
  MeterLedger(const MeterLedger&) = delete;
  MeterLedger& operator=(const MeterLedger&) = delete;
  void record(const char* tenant, const char* cost_usd, const char* equiv_usd,
              uint32_t tier = BVM_METER_TIER_LOCAL, uint64_t ts_s = 1760000000ull) {
    bvm_meter_record_t r{};
    std::strncpy(r.tenant_id, tenant, sizeof(r.tenant_id) - 1);
    r.tier = tier; r.ts_unix_s = ts_s;
    if (bvm_dec_parse(cost_usd, std::strlen(cost_usd), &r.actual_cost) != BVM_OK ||
        bvm_dec_parse(equiv_usd, std::strlen(equiv_usd), &r.cloud_equiv) != BVM_OK ||
        bvm_meter_record(h_, &r) != BVM_OK) {
      throw std::runtime_error("meter_record failed");
    }
  }
  bvm_meter_statement_t export_statement(const char* tenant = "*") const {
    bvm_meter_statement_t st{};
    if (bvm_meter_export_statement(h_, tenant, &st) != BVM_OK) throw std::runtime_error("export failed");
    return st;
  }

 private:
  bvm_meter_ledger_t* h_ = nullptr;
};

class ShmRing {
 public:
  explicit ShmRing(size_t cap_pow2) : r_(bvm_shm_ring_create(cap_pow2)) {
    if (r_ == nullptr) throw std::runtime_error("shm_ring_create failed");
  }
  ~ShmRing() { bvm_shm_ring_destroy(r_); }
  ShmRing(const ShmRing&) = delete;
  ShmRing& operator=(const ShmRing&) = delete;
  int32_t push(const bvm_shm_envelope_t& env) noexcept { return bvm_shm_ring_push(r_, &env); }
  int32_t pop(bvm_shm_envelope_t& out) noexcept { return bvm_shm_ring_pop(r_, &out); }

 private:
  bvm_shm_ring_t* r_ = nullptr;
};

class TenantManager {
 public:
  explicit TenantManager(const uint8_t master_root[32]) : m_(bvm_tenant_mgr_create(master_root)) {
    if (m_ == nullptr) throw std::runtime_error("tenant_mgr_create failed");
  }
  ~TenantManager() { bvm_tenant_mgr_destroy(m_); }
  TenantManager(const TenantManager&) = delete;
  TenantManager& operator=(const TenantManager&) = delete;
  int32_t register_tenant(const char* id, std::string_view dsl, double budget = 100.0) {
    return bvm_tenant_register(m_, id, dsl.data(), dsl.size(), budget);
  }
  int32_t quarantine(const char* id, bool q) { return bvm_tenant_quarantine(m_, id, q ? 1 : 0); }
  int32_t eval(const char* id, const bvm_request_ctx_t& ctx, bvm_exec_result_t& out) {
    return bvm_tenant_eval(m_, id, &ctx, &out);
  }

 private:
  bvm_tenant_mgr_t* m_ = nullptr;
};

inline bool sql_blocked(std::string_view sql) noexcept {
  bvm_ast_result_t r{};
  return bvm_sql_ast_check(sql.data(), sql.size(), &r) == BVM_OK && r.blocked != 0;
}

inline bool shell_blocked(std::string_view cmd, const char* ws = "/ws") noexcept {
  bvm_ast_result_t r{};
  return bvm_shell_ast_check(cmd.data(), cmd.size(), ws, &r) == BVM_OK && r.blocked != 0;
}

inline bool i18n_blocked(std::string_view text) noexcept {
  bvm_i18n_result_t r{};
  return bvm_i18n_scan(text.data(), text.size(), &r) == BVM_OK && r.blocked != 0;
}

inline bool aes_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                            const std::vector<uint8_t>& pt, std::vector<uint8_t>& ct,
                            uint8_t tag[16], const uint8_t* aad = nullptr, size_t aad_len = 0) {
  ct.resize(pt.size());
  return bvm_aes256_gcm_encrypt(key, iv, aad, aad_len, pt.empty() ? nullptr : pt.data(),
                                pt.size(), ct.empty() ? nullptr : ct.data(), tag) == BVM_OK;
}

inline bool pack_conflict_free(uint32_t pack_id) noexcept {
  bvm_smt_min_report_t rep{};
  return bvm_pack_verify_conflict_free(pack_id, &rep) == BVM_OK && rep.redundant_count == 0;
}

inline bool verify_bytecode_safe(const bvm_program_t& prog,
                                 bvm_static_verify_report_t* rep = nullptr) noexcept {
  return bvm_verify_bytecode(&prog, rep) == BVM_OK;
}

inline std::string export_smtlib2(const bvm_program_t& base_p, const bvm_program_t& cand_p) {
  std::string out(16384, '\0');
  size_t len = 0;
  if (bvm_export_smtlib2(&base_p, &cand_p, out.data(), out.size(), &len) != BVM_OK) {
    throw std::runtime_error("export_smtlib2 failed");
  }
  out.resize(len);
  return out;
}

inline bvm_media_scan_result_t scan_media(const uint8_t* data, size_t len) noexcept {
  bvm_media_scan_result_t r{};
  bvm_multimodal_scan(data, len, &r);
  return r;
}

inline bvm_model_scan_result_t scan_pickle(const uint8_t* data, size_t len) noexcept {
  bvm_model_scan_result_t r{};
  bvm_model_scan_pickle(data, len, &r);
  return r;
}

class HsmSession {
 public:
  explicit HsmSession(const uint8_t pin_seed[32]) {
    if (bvm_hsm_open(pin_seed, &s_) != BVM_OK) throw std::runtime_error("hsm_open failed");
  }
  ~HsmSession() { bvm_hsm_close(s_); }
  HsmSession(const HsmSession&) = delete;
  HsmSession& operator=(const HsmSession&) = delete;
  HsmSession(HsmSession&& o) noexcept : s_(std::exchange(o.s_, nullptr)) {}
  bvm_hsm_session_t* raw() const noexcept { return s_; }
  int32_t generate_key(uint32_t id, uint32_t usage, uint8_t pk[32]) noexcept {
    return bvm_hsm_generate_key(s_, id, usage, pk);
  }
  int32_t sign(uint32_t id, const uint8_t* msg, size_t len, uint8_t sig[64]) noexcept {
    return bvm_hsm_sign(s_, id, msg, len, sig);
  }
  int32_t rewrap_dek(const bvm_hsm_wrapped_dek_t& old_w, uint32_t new_kek,
                     const uint8_t nonce[12], bvm_hsm_wrapped_dek_t& out_w) noexcept {
    return bvm_hsm_rewrap_dek(s_, &old_w, new_kek, nonce, &out_w);
  }

 private:
  bvm_hsm_session_t* s_ = nullptr;
};

inline bool x509_spiffe_ok(const uint8_t* der, size_t len, const char* domain,
                           std::string& out_uri) {
  bvm_x509_cert_t cert{};
  char buf[BVM_X509_SPIFFE_CAP]{};
  if (bvm_x509_parse_der(der, len, &cert) != BVM_OK) return false;
  if (bvm_x509_extract_spiffe(&cert, domain, buf, sizeof(buf)) != BVM_OK) return false;
  out_uri = buf;
  return true;
}

inline int32_t grpc_extproc_inspect(const uint8_t key[32], const char* tenant,
                                    const uint8_t* frame, size_t len,
                                    bvm_extproc_decision_t& dec,
                                    uint8_t* resp, size_t cap, size_t& resp_len) noexcept {
  return bvm_grpc_inspect_extproc(key, tenant, frame, len, &dec, resp, cap, &resp_len);
}

inline bool frost_verify_ed25519(const uint8_t pk[32], const uint8_t* msg, size_t len,
                                 const uint8_t sig[64]) noexcept {
  return bvm_ed25519_verify(msg, len, pk, sig) == BVM_OK;
}

}  // namespace bvm

#endif  // BASTION_VM_HPP
