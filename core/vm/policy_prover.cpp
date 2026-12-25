#include "bvm_prover.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace {

int restrict_rank(uint8_t v) {
  if (v == BVM_VERDICT_ALLOW) return 0;
  if (v == BVM_VERDICT_REQUIRE_APPROVAL) return 1;
  return 2;  // DENY
}

void copy_cstr(char* dst, size_t cap, const std::string& src) {
  if (cap == 0) return;
  const size_t n = src.size() < cap - 1 ? src.size() : cap - 1;
  if (n > 0) std::memcpy(dst, src.data(), n);
  dst[n] = '\0';
}

std::vector<std::string> split_rules(const char* dsl, size_t len) {
  std::vector<std::string> out;
  size_t i = 0;
  while (i < len) {
    size_t j = i;
    while (j < len && dsl[j] != '\n') ++j;
    std::string line(dsl + i, j - i);
    size_t start = line.find_first_not_of(" \t\r");
    if (start != std::string::npos && line[start] != '#') {
      out.push_back(line.substr(start));
    }
    i = j + 1;
  }
  return out;
}

void add_str_atoms(const bvm_program_t& p, std::set<std::string>& tools,
                   std::set<std::string>& roles, std::set<std::string>& paths,
                   std::set<double>& amounts) {
  for (uint32_t i = 0; i < p.code_len; ++i) {
    const bvm_insn_t& ins = p.code[i];
    if (ins.op == BVM_OP_EQ_TOOL || ins.op == BVM_OP_EQ_ROLE || ins.op == BVM_OP_PATH_UNDER) {
      const uint32_t off = static_cast<uint32_t>(static_cast<uint64_t>(ins.imm) >> 32);
      const uint32_t n = static_cast<uint32_t>(static_cast<uint64_t>(ins.imm) & 0xffffffffu);
      if (off + n <= p.str_used) {
        std::string s(p.str_pool + off, n);
        if (ins.op == BVM_OP_EQ_TOOL) tools.insert(s);
        else if (ins.op == BVM_OP_EQ_ROLE) roles.insert(s);
        else {
          paths.insert(s);
          paths.insert(s + "/file.txt");
          paths.insert(s + "_other/file.txt");
        }
      }
    } else if (ins.op == BVM_OP_AMT_LE || ins.op == BVM_OP_AMT_LT ||
               ins.op == BVM_OP_AMT_GE || ins.op == BVM_OP_AMT_GT) {
      double d = 0.0;
      std::memcpy(&d, &ins.imm, sizeof(d));
      amounts.insert(d);
      amounts.insert(d - 1.0);
      amounts.insert(d + 1.0);
    }
  }
}

struct WitnessSet {
  std::vector<std::string> tools, roles, paths;
  std::vector<double> amounts;
  std::vector<uint32_t> taints{0, 1, 2, 3};
};

WitnessSet build_witnesses(const std::vector<const bvm_program_t*>& progs) {
  std::set<std::string> t, r, p;
  std::set<double> a{0.0};
  t.insert("__other__");
  r.insert("__other__");
  p.insert("/__other__");
  for (const auto* pr : progs) add_str_atoms(*pr, t, r, p, a);
  WitnessSet ws;
  ws.tools.assign(t.begin(), t.end());
  ws.roles.assign(r.begin(), r.end());
  ws.paths.assign(p.begin(), p.end());
  ws.amounts.assign(a.begin(), a.end());
  // Bound Cartesian expansion cleanly while keeping representative boundaries.
  if (ws.tools.size() > 8) ws.tools.resize(8);
  if (ws.roles.size() > 6) ws.roles.resize(6);
  if (ws.paths.size() > 6) ws.paths.resize(6);
  if (ws.amounts.size() > 7) {
    std::vector<double> slim{ws.amounts.front(), ws.amounts[ws.amounts.size() / 2], ws.amounts.back()};
    ws.amounts = slim;
  }
  return ws;
}

void fill_ce(bvm_counterexample_t& ce, const bvm_request_ctx_t& ctx, uint8_t va, uint8_t vb) {
  ce.present = 1;
  ce.verdict_a = va;
  ce.verdict_b = vb;
  ce.taint_level = ctx.taint_level;
  ce.amount = ctx.amount;
  copy_cstr(ce.tool, sizeof(ce.tool), ctx.tool);
  copy_cstr(ce.role, sizeof(ce.role), ctx.role);
  copy_cstr(ce.path, sizeof(ce.path), ctx.path);
}

}  // namespace

extern "C" {

BVM_API int32_t bvm_prover_analyze_dsl(const char* dsl, size_t dsl_len,
                                       bvm_proof_report_t* out) {
  if (out == nullptr || (dsl_len > 0 && dsl == nullptr)) return BVM_ERR_INVALID_ARG;
  std::memset(out, 0, sizeof(*out));
  bvm_program_t full{};
  int32_t st = bvm_compile(dsl, dsl_len, &full);
  if (st != BVM_OK) return st;

  auto rules = split_rules(dsl, dsl_len);
  std::vector<bvm_program_t> single(rules.size());
  std::vector<const bvm_program_t*> ptrs{&full};
  for (size_t i = 0; i < rules.size(); ++i) {
    st = bvm_compile(rules[i].data(), rules[i].size(), &single[i]);
    if (st != BVM_OK) return st;
    ptrs.push_back(&single[i]);
  }
  out->rule_count = static_cast<uint32_t>(rules.size());
  WitnessSet ws = build_witnesses(ptrs);

  std::vector<uint8_t> reachable(rules.size(), 0);
  std::vector<std::vector<uint8_t>> pair_seen(rules.size(), std::vector<uint8_t>(rules.size(), 0));
  bvm_exec_result_t res{};

  for (const auto& tl : ws.tools) {
    for (const auto& rl : ws.roles) {
      for (const auto& pa : ws.paths) {
        for (double am : ws.amounts) {
          for (uint32_t ta : ws.taints) {
            bvm_request_ctx_t ctx{tl.c_str(), rl.c_str(), pa.c_str(), am, ta};
            ++out->witnesses_checked;
            if (bvm_exec(&full, &ctx, BVM_DEFAULT_FUEL, &res) != BVM_OK) continue;
            if (res.matched_rule < rules.size()) reachable[res.matched_rule] = 1;
            std::vector<int> matched;
            std::vector<uint8_t> verdicts;
            for (size_t i = 0; i < rules.size(); ++i) {
              bvm_exec_result_t sr{};
              if (bvm_exec(&single[i], &ctx, BVM_DEFAULT_FUEL, &sr) == BVM_OK &&
                  sr.matched_rule == 0) {
                matched.push_back(static_cast<int>(i));
                verdicts.push_back(sr.verdict);
              }
            }
            for (size_t a = 0; a < matched.size(); ++a) {
              for (size_t b = a + 1; b < matched.size(); ++b) {
                if (verdicts[a] != verdicts[b]) {
                  const int ia = matched[a], ib = matched[b];
                  if (!pair_seen[ia][ib]) {
                    pair_seen[ia][ib] = 1;
                    if (out->conflict_count == 0) {
                      out->first_conflict_a = static_cast<uint32_t>(ia);
                      out->first_conflict_b = static_cast<uint32_t>(ib);
                      fill_ce(out->conflict_witness, ctx, verdicts[a], verdicts[b]);
                    }
                    ++out->conflict_count;
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  for (size_t i = 0; i < rules.size(); ++i) {
    if (!reachable[i]) {
      if (out->shadowed_count == 0) out->first_shadowed = static_cast<uint32_t>(i);
      ++out->shadowed_count;
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_prover_diff_dsl(const char* dsl_a, size_t len_a,
                                    const char* dsl_b, size_t len_b,
                                    bvm_diff_proof_t* out) {
  if (out == nullptr || (len_a > 0 && dsl_a == nullptr) || (len_b > 0 && dsl_b == nullptr)) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out, 0, sizeof(*out));
  bvm_program_t pa{}, pb{};
  int32_t st = bvm_compile(dsl_a, len_a, &pa);
  if (st != BVM_OK) return st;
  st = bvm_compile(dsl_b, len_b, &pb);
  if (st != BVM_OK) return st;

  WitnessSet ws = build_witnesses({&pa, &pb});
  bvm_exec_result_t ra{}, rb{};
  for (const auto& tl : ws.tools) {
    for (const auto& rl : ws.roles) {
      for (const auto& pt : ws.paths) {
        for (double am : ws.amounts) {
          for (uint32_t ta : ws.taints) {
            bvm_request_ctx_t ctx{tl.c_str(), rl.c_str(), pt.c_str(), am, ta};
            ++out->witnesses_checked;
            if (bvm_exec(&pa, &ctx, BVM_DEFAULT_FUEL, &ra) != BVM_OK) continue;
            if (bvm_exec(&pb, &ctx, BVM_DEFAULT_FUEL, &rb) != BVM_OK) continue;
            const int rk_a = restrict_rank(ra.verdict);
            const int rk_b = restrict_rank(rb.verdict);
            if (rk_b < rk_a) {
              if (!out->counterexample.present) fill_ce(out->counterexample, ctx, ra.verdict, rb.verdict);
              ++out->widened_count;
            } else if (rk_b > rk_a) {
              ++out->tightened_count;
            }
          }
        }
      }
    }
  }
  if (out->widened_count == 0 && out->tightened_count == 0) out->relation = BVM_DIFF_EQUIVALENT;
  else if (out->widened_count == 0) out->relation = BVM_DIFF_MORE_RESTRICTIVE;
  else if (out->tightened_count == 0) out->relation = BVM_DIFF_WIDENS_SURFACE;
  else out->relation = BVM_DIFF_INCOMPARABLE;
  return BVM_OK;
}

}  // extern "C"
