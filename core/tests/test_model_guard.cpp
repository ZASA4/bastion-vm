#include "bvm_model_guard.h"
#include "bvm_crypto.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

void chk_mg(bool cond, const char* msg, int& fails) {
  if (!cond) { std::fprintf(stderr, "FAIL[model_guard]: %s\n", msg); ++fails; }
}

std::vector<uint8_t> make_safetensors(const std::string& json, size_t data_len) {
  std::vector<uint8_t> out(8 + json.size() + data_len, 0);
  const uint64_t hlen = json.size();
  for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>((hlen >> (i * 8)) & 0xffu);
  std::memcpy(out.data() + 8, json.data(), json.size());
  return out;
}

std::vector<uint8_t> make_gguf(const std::string& meta) {
  std::vector<uint8_t> out(24 + meta.size(), 0);
  std::memcpy(out.data(), "GGUF", 4);
  out[4] = 3;  // version 3
  std::memcpy(out.data() + 24, meta.data(), meta.size());
  return out;
}

}  // namespace

int run_model_guard_tests() {
  int fails = 0;
  bvm_model_scan_result_t r{};

  // 1. Pickle RCE protocols 0, 2, 4
  const char* p0 = "cos\nsystem\n(S'id'\ntR.";
  chk_mg(bvm_model_scan_pickle(reinterpret_cast<const uint8_t*>(p0), std::strlen(p0), &r) == BVM_OK &&
         r.blocked == 1u, "pickle p0 os.system blocked", fails);
  const uint8_t p2[] = {0x80, 0x02, 'c', 's', 'u', 'b', 'p', 'r', 'o', 'c', 'e', 's', 's', '\n',
                        'P', 'o', 'p', 'e', 'n', '\n', ')', 'R', '.'};
  chk_mg(bvm_model_scan_pickle(p2, sizeof(p2), &r) == BVM_OK && r.blocked == 1u,
         "pickle p2 subprocess.Popen blocked", fails);
  const uint8_t p4[] = {0x80, 0x04, 0x8c, 8, 'b','u','i','l','t','i','n','s',
                        0x8c, 4, 'e','v','a','l', 0x93, 'R', '.'};
  chk_mg(bvm_model_scan_pickle(p4, sizeof(p4), &r) == BVM_OK && r.blocked == 1u,
         "pickle p4 builtins.eval blocked", fails);

  // Benign tensor-only pickle allowed
  const uint8_t benign[] = {0x80, 0x04, '}', 0x8c, 7, 'w','e','i','g','h','t','s', 'K', 1, 's', '.'};
  chk_mg(bvm_model_scan_pickle(benign, sizeof(benign), &r) == BVM_OK && r.blocked == 0u,
         "benign pickle allowed", fails);

  // 2. Safetensors valid vs overlapping offsets
  auto st_ok = make_safetensors("{\"w1\":{\"data_offsets\":[0,16]},\"w2\":{\"data_offsets\":[16,32]}}", 32);
  chk_mg(bvm_model_scan_safetensors(st_ok.data(), st_ok.size(), &r) == BVM_OK && r.blocked == 0u,
         "valid safetensors allowed", fails);
  auto st_bad = make_safetensors("{\"w1\":{\"data_offsets\":[0,24]},\"w2\":{\"data_offsets\":[16,32]}}", 32);
  chk_mg(bvm_model_scan_safetensors(st_bad.data(), st_bad.size(), &r) == BVM_OK && r.blocked == 1u,
         "overlapping safetensors blocked", fails);

  // 3. GGUF v3 valid vs Jinja2 SSTI chat_template
  auto g_ok = make_gguf("tokenizer.chat_template={{ messages[0].content }}");
  chk_mg(bvm_model_scan_gguf(g_ok.data(), g_ok.size(), &r) == BVM_OK && r.blocked == 0u,
         "clean gguf allowed", fails);
  auto g_bad = make_gguf("tokenizer.chat_template={{ ''.__class__.__mro__[1].__subclasses__() }}");
  chk_mg(bvm_model_scan_gguf(g_bad.data(), g_bad.size(), &r) == BVM_OK && r.blocked == 1u,
         "gguf jinja2 ssti blocked", fails);

  // 4. SLSA v1 / in-toto Hybrid Ed25519 + ML-DSA-65 provenance
  uint8_t ed_seed[32]{0x12}, pq_seed[32]{0x34}, pq_rnd[32]{0x56};
  uint8_t hpk[BVM_HYBRID_SIG_PK_BYTES]{}, hsk[BVM_HYBRID_SIG_SK_BYTES]{};
  bvm_hybrid_sig_keygen_derand(ed_seed, pq_seed, hpk, hsk);
  uint8_t art_sha[32]{0xab, 0xcd};
  bvm_slsa_provenance_t prov{};
  chk_mg(bvm_slsa_sign_provenance(art_sha, "spiffe://corp.internal/ci/model-builder",
                                  "deadbeef1234", hsk, pq_rnd, &prov) == BVM_OK, "slsa sign", fails);
  chk_mg(bvm_slsa_verify_provenance(&prov, art_sha, "corp.internal", hpk) == BVM_OK,
         "slsa verify ok", fails);
  bvm_slsa_provenance_t tam = prov;
  tam.source_commit[0] = 'X';
  chk_mg(bvm_slsa_verify_provenance(&tam, art_sha, "corp.internal", hpk) != BVM_OK,
         "slsa tamper rejected", fails);
  return fails;
}
