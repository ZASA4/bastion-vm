#include "bvm_tx.h"
#include "bvm_crypto.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
  #include <sys/clonefile.h>
#endif

namespace fs = std::filesystem;

struct bvm_tx {
  std::string workspace;
  std::string snapshot_dir;
  uint8_t initial_manifest[32]{};
  bool active = false;
  bool used_clonefile = false;
};

namespace {

std::atomic<uint64_t> g_tx_seq{0};

bool has_parent_escape(const char* p) {
  if (p == nullptr) return true;
  const std::string s(p);
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && s[i] == '/') ++i;
    size_t j = i;
    while (j < s.size() && s[j] != '/') ++j;
    if (j - i == 2 && s[i] == '.' && s[i + 1] == '.') return true;
    i = j;
  }
  return false;
}

bool copy_tree_posix(const fs::path& src, const fs::path& dst) {
  std::error_code ec;
  fs::create_directories(dst, ec);
  if (ec) return false;
  fs::copy(src, dst, fs::copy_options::recursive | fs::copy_options::copy_symlinks |
                         fs::copy_options::overwrite_existing, ec);
  return !ec;
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_tx_check_path(const char* workspace_root,
                                  const char* candidate_path,
                                  char* out_resolved,
                                  size_t out_cap) {
  if (workspace_root == nullptr || candidate_path == nullptr) return BVM_ERR_INVALID_ARG;
  if (has_parent_escape(candidate_path)) return BVM_ERR_PATH_JAIL;
  char root_buf[PATH_MAX]{};
  if (::realpath(workspace_root, root_buf) == nullptr) return BVM_ERR_PATH_JAIL;
  const fs::path root_p(root_buf);
  fs::path full = fs::path(candidate_path).is_absolute()
                      ? fs::path(candidate_path)
                      : (root_p / candidate_path);
  std::error_code ec;
  fs::path norm = fs::weakly_canonical(full, ec);
  if (ec) return BVM_ERR_PATH_JAIL;
  const std::string rs = root_p.string();
  const std::string ns = norm.string();
  if (ns.size() < rs.size() || ns.compare(0, rs.size(), rs) != 0) return BVM_ERR_PATH_JAIL;
  if (ns.size() > rs.size() && ns[rs.size()] != '/') return BVM_ERR_PATH_JAIL;
  if (out_resolved != nullptr && out_cap > 0) {
    if (ns.size() + 1 > out_cap) return BVM_ERR_BUFFER_TOO_SMALL;
    std::memcpy(out_resolved, ns.data(), ns.size());
    out_resolved[ns.size()] = '\0';
  }
  return BVM_OK;
}

BVM_API int32_t bvm_tx_manifest_sha256(const char* workspace_root,
                                       uint8_t out_hash[32]) {
  if (workspace_root == nullptr || out_hash == nullptr) return BVM_ERR_INVALID_ARG;
  std::error_code ec;
  if (!fs::exists(workspace_root, ec) || !fs::is_directory(workspace_root, ec)) {
    return BVM_ERR_TX_FAIL;
  }
  const fs::path root(workspace_root);
  std::vector<std::string> rels;
  for (auto it = fs::recursive_directory_iterator(root, ec);
       it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (ec) return BVM_ERR_TX_FAIL;
    if (!it->is_regular_file(ec)) continue;
    rels.push_back(fs::relative(it->path(), root, ec).generic_string());
  }
  std::sort(rels.begin(), rels.end());
  std::vector<uint8_t> acc;
  for (const auto& rel : rels) {
    const std::string p = (root / rel).string();
    std::ifstream ifs(p, std::ios::binary);
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)),
                              std::istreambuf_iterator<char>());
    uint8_t fh[32]{};
    bvm_sha256(data.empty() ? nullptr : data.data(), data.size(), fh);
    const uint8_t* rp = reinterpret_cast<const uint8_t*>(rel.data());
    acc.insert(acc.end(), rp, rp + rel.size());
    acc.push_back(0);
    acc.insert(acc.end(), fh, fh + 32);
  }
  return bvm_sha256(acc.empty() ? nullptr : acc.data(), acc.size(), out_hash);
}

BVM_API bvm_tx_t* bvm_tx_begin(const char* workspace_root) {
  if (workspace_root == nullptr) return nullptr;
  char root_buf[PATH_MAX]{};
  if (::realpath(workspace_root, root_buf) == nullptr) return nullptr;
  auto* tx = new bvm_tx();
  tx->workspace = root_buf;
  if (bvm_tx_manifest_sha256(tx->workspace.c_str(), tx->initial_manifest) != BVM_OK) {
    delete tx;
    return nullptr;
  }
  const uint64_t seq = g_tx_seq.fetch_add(1, std::memory_order_relaxed);
  tx->snapshot_dir = tx->workspace + ".bvm_snap_" + std::to_string(::getpid()) + "_" + std::to_string(seq);
  std::error_code ec;
  fs::remove_all(tx->snapshot_dir, ec);
#if defined(__APPLE__)
  if (::clonefile(tx->workspace.c_str(), tx->snapshot_dir.c_str(), 0) == 0) {
    tx->used_clonefile = true;
    tx->active = true;
    return tx;
  }
#endif
  if (!copy_tree_posix(tx->workspace, tx->snapshot_dir)) {
    fs::remove_all(tx->snapshot_dir, ec);
    delete tx;
    return nullptr;
  }
  tx->used_clonefile = false;
  tx->active = true;
  return tx;
}

BVM_API int32_t bvm_tx_commit(bvm_tx_t* tx) {
  if (tx == nullptr || !tx->active) return BVM_ERR_TX_FAIL;
  std::error_code ec;
  fs::remove_all(tx->snapshot_dir, ec);
  tx->active = false;
  return BVM_OK;
}

BVM_API int32_t bvm_tx_rollback(bvm_tx_t* tx) {
  if (tx == nullptr || !tx->active) return BVM_ERR_TX_FAIL;
  std::error_code ec;
  fs::remove_all(tx->workspace, ec);
  bool ok = false;
#if defined(__APPLE__)
  if (::clonefile(tx->snapshot_dir.c_str(), tx->workspace.c_str(), 0) == 0) {
    ok = true;
  }
#endif
  if (!ok) ok = copy_tree_posix(tx->snapshot_dir, tx->workspace);
  fs::remove_all(tx->snapshot_dir, ec);
  tx->active = false;
  if (!ok) return BVM_ERR_TX_FAIL;
  uint8_t post[32]{};
  if (bvm_tx_manifest_sha256(tx->workspace.c_str(), post) != BVM_OK) return BVM_ERR_TX_FAIL;
  return bvm_ct_equal(tx->initial_manifest, post, 32) ? BVM_OK : BVM_ERR_TAMPERED;
}

BVM_API int32_t bvm_tx_used_clonefile(const bvm_tx_t* tx) {
  return (tx != nullptr && tx->used_clonefile) ? 1 : 0;
}

BVM_API void bvm_tx_destroy(bvm_tx_t* tx) {
  if (tx == nullptr) return;
  if (tx->active) {
    std::error_code ec;
    fs::remove_all(tx->snapshot_dir, ec);
  }
  delete tx;
}

}  // extern "C"
