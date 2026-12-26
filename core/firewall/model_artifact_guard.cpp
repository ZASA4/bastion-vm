#include "bvm_model_guard.h"
#include "bvm_auth.h"
#include "bvm_crypto.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

bool is_dangerous_mod(const std::string& sym) {
  static const char* const kMods[] = {
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "eval",
    "exec", "socket", "webbrowser", "ctypes", "importlib", "shutil", "system", "popen"
  };
  for (const char* m : kMods) {
    const size_t ml = std::strlen(m);
    if (sym == m) return true;
    if (sym.size() > ml && std::memcmp(sym.data(), m, ml) == 0 && sym[ml] == '.') return true;
    if (sym.find(std::string(".") + m) != std::string::npos) return true;
  }
  return false;
}

void block_model(bvm_model_scan_result_t* out, const char* sym, const char* reason) {
  out->blocked = 1u;
  if (sym != nullptr) std::snprintf(out->dangerous_symbol, sizeof(out->dangerous_symbol), "%s", sym);
  std::snprintf(out->reason, sizeof(out->reason), "%s", reason);
}

uint32_t read_le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_le64(const uint8_t* p) {
  uint64_t r = 0;
  for (int i = 0; i < 8; ++i) r |= static_cast<uint64_t>(p[i]) << (i * 8);
  return r;
}

void slsa_digest(const bvm_slsa_provenance_t* prov, uint8_t out_hash[32]) {
  std::vector<uint8_t> buf;
  static const char kDom[] = "BVM-SLSA-V1-INTOTO";
  buf.insert(buf.end(), kDom, kDom + sizeof(kDom) - 1u);
  buf.insert(buf.end(), prov->artifact_sha256, prov->artifact_sha256 + 32);
  const size_t sl = std::strlen(prov->builder_spiffe);
  const size_t cl = std::strlen(prov->source_commit);
  buf.insert(buf.end(), prov->builder_spiffe, prov->builder_spiffe + sl);
  buf.push_back(0u);
  buf.insert(buf.end(), prov->source_commit, prov->source_commit + cl);
  bvm_sha256(buf.data(), buf.size(), out_hash);
}

bool contains_ssti(const std::string& s, std::string& hit) {
  static const char* const kSsti[] = {
    "__class__", "__mro__", "__subclasses__", "__globals__",
    "__builtins__", "__import__", "cycler", "lipsum", "os.popen", "os.system"
  };
  for (const char* p : kSsti) {
    if (s.find(p) != std::string::npos) { hit = p; return true; }
  }
  return false;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_model_scan_pickle(const uint8_t* data, size_t len, bvm_model_scan_result_t* out) {
  if (!out || (len > 0u && !data)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->format = BVM_MODEL_FMT_PICKLE;
  std::vector<std::string> stack;
  size_t pos = 0u;
  auto read_line = [&]() -> std::string {
    size_t st = pos;
    while (pos < len && data[pos] != '\n') ++pos;
    std::string line(reinterpret_cast<const char*>(data + st), pos - st);
    if (pos < len && data[pos] == '\n') ++pos;
    return line;
  };
  while (pos < len && out->opcodes_scanned < 65536u) {
    const uint8_t op = data[pos++];
    ++out->opcodes_scanned;
    if (op == 0x80u) { if (pos >= len) break; ++pos; }
    else if (op == 0x95u) { if (pos + 8u > len) break; pos += 8u; }
    else if (op == '.') { break; }
    else if (op == 'c' || op == 'i') {
      const std::string mod = read_line(), name = read_line(), full = mod + "." + name;
      if (is_dangerous_mod(mod) || is_dangerous_mod(full)) { block_model(out, full.c_str(), "pickle_dangerous_global"); return BVM_OK; }
      stack.push_back(full);
    } else if (op == 0x93u) {
      std::string name = !stack.empty() ? stack.back() : ""; if (!stack.empty()) stack.pop_back();
      std::string mod = !stack.empty() ? stack.back() : ""; if (!stack.empty()) stack.pop_back();
      const std::string full = mod + "." + name;
      if (is_dangerous_mod(mod) || is_dangerous_mod(full)) { block_model(out, full.c_str(), "pickle_dangerous_stack_global"); return BVM_OK; }
      stack.push_back(full);
    } else if (op == 0x8cu || op == 'U') {
      if (pos >= len) break;
      const size_t n = data[pos++];
      if (pos + n > len) break;
      stack.emplace_back(reinterpret_cast<const char*>(data + pos), n);
      pos += n;
    } else if (op == 'X' || op == 'T') {
      if (pos + 4u > len) break;
      const size_t n = read_le32(data + pos);
      pos += 4u;
      if (n > len - pos) break;
      stack.emplace_back(reinterpret_cast<const char*>(data + pos), n);
      pos += n;
    } else if (op == 'S') {
      std::string s = read_line();
      if (s.size() >= 2u && (s.front() == '\'' || s.front() == '"')) s = s.substr(1, s.size() - 2);
      stack.push_back(s);
    } else if (op == 'R') { // REDUCE
      if (stack.size() >= 2u) {
        const std::string fn = stack[stack.size() - 2u];
        if (is_dangerous_mod(fn)) {
          block_model(out, fn.c_str(), "pickle_dangerous_reduce");
          return BVM_OK;
        }
      }
    } else if (op == 'q' || op == 0x94u || op == 'h' || op == 'K') { // BINPUT/MEMOIZE/BINGET/BININT1
      if (op != 0x94u && pos < len) ++pos;
    } else if (op == 'M') {
      if (pos + 2u <= len) pos += 2u; else break;
    } else if (op == 'J') {
      if (pos + 4u <= len) pos += 4u; else break;
    }
    if (stack.size() > 1024u) stack.erase(stack.begin(), stack.begin() + 512);
  }
  return BVM_OK;
}

BVM_API int32_t bvm_model_scan_safetensors(const uint8_t* data, size_t len, bvm_model_scan_result_t* out) {
  if (!out || (len > 0u && !data)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->format = BVM_MODEL_FMT_SAFETENSORS;
  if (len < 8u) { block_model(out, "", "safetensors_truncated_header"); return BVM_OK; }
  const uint64_t hlen = read_le64(data);
  if (hlen == 0u || hlen > 104857600ULL || hlen > len - 8u) {
    block_model(out, "", "safetensors_invalid_header_len");
    return BVM_OK;
  }
  const size_t data_bytes = len - 8u - static_cast<size_t>(hlen);
  const std::string hdr(reinterpret_cast<const char*>(data + 8u), static_cast<size_t>(hlen));
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  size_t pos = 0u;
  while ((pos = hdr.find("\"data_offsets\"", pos)) != std::string::npos) {
    pos = hdr.find('[', pos);
    if (pos == std::string::npos) { block_model(out, "", "safetensors_malformed_offsets"); return BVM_OK; }
    char* e1 = nullptr;
    const uint64_t st = std::strtoull(hdr.c_str() + pos + 1u, &e1, 10);
    if (!e1 || *e1 != ',') { block_model(out, "", "safetensors_malformed_offsets"); return BVM_OK; }
    char* e2 = nullptr;
    const uint64_t en = std::strtoull(e1 + 1, &e2, 10);
    if (!e2 || en < st || en > data_bytes) {
      block_model(out, "data_offsets", "safetensors_offset_out_of_bounds");
      return BVM_OK;
    }
    ranges.emplace_back(st, en);
    pos = static_cast<size_t>(e2 - hdr.c_str());
    ++out->opcodes_scanned;
  }
  std::sort(ranges.begin(), ranges.end());
  for (size_t i = 1u; i < ranges.size(); ++i) {
    if (ranges[i].first < ranges[i - 1u].second) {
      block_model(out, "data_offsets", "safetensors_overlapping_tensors");
      return BVM_OK;
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_model_scan_gguf(const uint8_t* data, size_t len, bvm_model_scan_result_t* out) {
  if (!out || (len > 0u && !data)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  out->format = BVM_MODEL_FMT_GGUF;
  if (len < 24u || std::memcmp(data, "GGUF", 4) != 0) {
    block_model(out, "GGUF", "gguf_invalid_magic");
    return BVM_OK;
  }
  const uint32_t ver = read_le32(data + 4u);
  if (ver < 2u || ver > 3u) {
    block_model(out, "version", "gguf_unsupported_version");
    return BVM_OK;
  }
  const size_t scan_n = len < 262144u ? len : 262144u;
  const std::string blob(reinterpret_cast<const char*>(data), scan_n);
  std::string hit;
  if (contains_ssti(blob, hit)) {
    block_model(out, hit.c_str(), "gguf_jinja2_ssti_detected");
  }
  out->opcodes_scanned = 1u;
  return BVM_OK;
}

BVM_API int32_t bvm_slsa_sign_provenance(const uint8_t artifact_sha256[32],
                                         const char* builder_spiffe, const char* source_commit,
                                         const uint8_t hybrid_sk[BVM_HYBRID_SIG_SK_BYTES],
                                         const uint8_t pq_rnd[32], bvm_slsa_provenance_t* out) {
  if (!artifact_sha256 || !builder_spiffe || !source_commit || !hybrid_sk || !pq_rnd || !out) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out, 0, sizeof(*out));
  std::memcpy(out->artifact_sha256, artifact_sha256, 32);
  std::snprintf(out->builder_spiffe, sizeof(out->builder_spiffe), "%s", builder_spiffe);
  std::snprintf(out->source_commit, sizeof(out->source_commit), "%s", source_commit);
  uint8_t dig[32]{};
  slsa_digest(out, dig);
  const int32_t rc1 = bvm_ed25519_sign(dig, 32, hybrid_sk, out->hybrid_sig);
  if (rc1 != BVM_OK) return rc1;
  return bvm_mldsa65_sign_derand(dig, 32, hybrid_sk + 64, pq_rnd, out->hybrid_sig + 64);
}

BVM_API int32_t bvm_slsa_verify_provenance(const bvm_slsa_provenance_t* prov,
                                           const uint8_t expected_sha256[32],
                                           const char* expected_domain,
                                           const uint8_t hybrid_pk[BVM_HYBRID_SIG_PK_BYTES]) {
  if (!prov || !expected_sha256 || !hybrid_pk) return BVM_ERR_INVALID_ARG;
  if (!bvm_ct_equal(prov->artifact_sha256, expected_sha256, 32)) return BVM_ERR_AUTH_FAIL;
  if (expected_domain && expected_domain[0] != '\0') {
    char dom[64]{}, path[128]{};
    if (bvm_spiffe_validate(prov->builder_spiffe, std::strlen(prov->builder_spiffe),
                            expected_domain, dom, sizeof(dom), path, sizeof(path)) != BVM_OK) {
      return BVM_ERR_AUTH_FAIL;
    }
  }
  uint8_t dig[32]{};
  slsa_digest(prov, dig);
  return bvm_hybrid_sig_verify(dig, 32, hybrid_pk, prov->hybrid_sig);
}

}  // extern "C"
