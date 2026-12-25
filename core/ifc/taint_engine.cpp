#include "bvm_ifc.h"
#include "bvm_crypto.h"

#include <cstring>
#include <mutex>
#include <queue>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct bvm_ifc_engine {
  mutable std::mutex mu;
  uint8_t declass_pk[32]{};
  bool has_pk = false;
  std::unordered_map<uint64_t, uint32_t> labels;
  std::unordered_map<uint64_t, std::string> tags;
  std::unordered_map<uint64_t, std::vector<uint64_t>> rev_edges;  // dst -> srcs
  std::unordered_set<uint64_t> declassified_nodes;
};

namespace {

uint32_t join_label(uint32_t a, uint32_t b) {
  const uint32_t ca = a & BVM_TAINT_LEVEL_MASK;
  const uint32_t cb = b & BVM_TAINT_LEVEL_MASK;
  const uint32_t conf = ca > cb ? ca : cb;
  const uint32_t integ = (a | b) & BVM_TAINT_UNTRUSTED_EXT;
  return conf | integ;
}

uint32_t effective_locked(const bvm_ifc_engine_t* eng, uint64_t node_id) {
  uint32_t acc = BVM_CONF_PUBLIC;
  auto it0 = eng->labels.find(node_id);
  if (it0 != eng->labels.end()) acc = join_label(acc, it0->second);
  if (eng->declassified_nodes.count(node_id) != 0) {
    // Verified declassifier gate cuts upstream taint propagation for this node.
    return acc;
  }
  if (eng->rev_edges.find(node_id) == eng->rev_edges.end()) {
    return acc;
  }
  std::unordered_set<uint64_t> visited;
  std::queue<uint64_t> q;
  visited.insert(node_id);
  q.push(node_id);
  while (!q.empty()) {
    const uint64_t cur = q.front();
    q.pop();
    auto rit = eng->rev_edges.find(cur);
    if (rit == eng->rev_edges.end()) continue;
    for (uint64_t src : rit->second) {
      if (!visited.insert(src).second) continue;
      auto sit = eng->labels.find(src);
      if (sit != eng->labels.end()) acc = join_label(acc, sit->second);
      // Do not propagate across a verified declassified boundary node.
      if (eng->declassified_nodes.count(src) == 0) {
        q.push(src);
      }
    }
  }
  return acc;
}

void build_declass_msg(uint64_t node_id, uint32_t new_label, uint8_t msg[16]) {
  std::memcpy(msg, "BVM_DCL!", 8);
  for (int i = 0; i < 4; ++i) msg[8 + i] = static_cast<uint8_t>((node_id >> (i * 8)) & 0xffu);
  for (int i = 0; i < 4; ++i) msg[12 + i] = static_cast<uint8_t>((new_label >> (i * 8)) & 0xffu);
}

}  // namespace

extern "C" {

BVM_API bvm_ifc_engine_t* bvm_ifc_create(const uint8_t declass_pk[32]) {
  auto* eng = new bvm_ifc_engine();
  if (declass_pk != nullptr) {
    std::memcpy(eng->declass_pk, declass_pk, 32);
    eng->has_pk = true;
  }
  return eng;
}

BVM_API void bvm_ifc_destroy(bvm_ifc_engine_t* eng) {
  delete eng;
}

BVM_API int32_t bvm_ifc_label_node(bvm_ifc_engine_t* eng, uint64_t node_id,
                                   uint32_t label, const char* tag) {
  if (eng == nullptr) return BVM_ERR_INVALID_ARG;
  if ((label & BVM_TAINT_LEVEL_MASK) > BVM_CONF_SECRET) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  auto it = eng->labels.find(node_id);
  if (it == eng->labels.end()) eng->labels[node_id] = label;
  else it->second = join_label(it->second, label);  // monotonic taint join
  if (tag != nullptr) eng->tags[node_id] = tag;
  return BVM_OK;
}

BVM_API int32_t bvm_ifc_add_edge(bvm_ifc_engine_t* eng, uint64_t src_id,
                                 uint64_t dst_id) {
  if (eng == nullptr) return BVM_ERR_INVALID_ARG;
  if (src_id == dst_id) return BVM_OK;
  std::lock_guard<std::mutex> lk(eng->mu);
  eng->rev_edges[dst_id].push_back(src_id);
  return BVM_OK;
}

BVM_API int32_t bvm_ifc_effective_label(const bvm_ifc_engine_t* eng,
                                        uint64_t node_id, uint32_t* out_label) {
  if (eng == nullptr || out_label == nullptr) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  *out_label = effective_locked(eng, node_id);
  return BVM_OK;
}

BVM_API int32_t bvm_ifc_declassify(bvm_ifc_engine_t* eng, uint64_t node_id,
                                   uint32_t new_label, const uint8_t sig[64]) {
  if (eng == nullptr || sig == nullptr) return BVM_ERR_INVALID_ARG;
  if ((new_label & BVM_TAINT_LEVEL_MASK) > BVM_CONF_SECRET) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  if (!eng->has_pk) return BVM_ERR_AUTH_FAIL;
  uint8_t msg[16]{};
  build_declass_msg(node_id, new_label, msg);
  if (bvm_ed25519_verify(msg, sizeof(msg), eng->declass_pk, sig) != BVM_OK) {
    return BVM_ERR_AUTH_FAIL;
  }
  eng->labels[node_id] = new_label;
  eng->declassified_nodes.insert(node_id);
  return BVM_OK;
}

BVM_API int32_t bvm_ifc_check_sink(const bvm_ifc_engine_t* eng,
                                   uint64_t node_id, uint32_t sink_kind,
                                   uint32_t max_allowed_conf,
                                   int allow_untrusted) {
  if (eng == nullptr || sink_kind > BVM_SINK_FIN_TX) return BVM_ERR_INVALID_ARG;
  std::lock_guard<std::mutex> lk(eng->mu);
  const uint32_t eff = effective_locked(eng, node_id);
  const uint32_t conf = eff & BVM_TAINT_LEVEL_MASK;
  const bool untrusted = (eff & BVM_TAINT_UNTRUSTED_EXT) != 0;
  // Critical sinks never accept untrusted external data unless explicitly allowed.
  if (untrusted && !allow_untrusted) {
    if (sink_kind == BVM_SINK_SHELL || sink_kind == BVM_SINK_SQL ||
        sink_kind == BVM_SINK_FIN_TX || sink_kind == BVM_SINK_HTTP_OUT ||
        sink_kind == BVM_SINK_FS_WRITE) {
      return BVM_ERR_TAINT_VIOLATION;
    }
  }
  if (conf > max_allowed_conf) return BVM_ERR_TAINT_VIOLATION;
  return BVM_OK;
}

}  // extern "C"
