#include "bvm_smt_prover.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <vector>

namespace {

bool rule_matches(const bvm_smt_rule_t& r, uint32_t tool, uint32_t role_bit,
                  double amt, uint32_t taint_bit) {
  if (r.tool_id != BVM_SMT_WILDCARD && r.tool_id != tool) return false;
  if (r.role_mask != BVM_SMT_WILDCARD && (r.role_mask & role_bit) == 0u) return false;
  if (r.taint_mask != BVM_SMT_WILDCARD && (r.taint_mask & taint_bit) == 0u) return false;
  if (amt < r.amount_lo || (!r.lo_inclusive && amt == r.amount_lo)) return false;
  if (amt > r.amount_hi || (!r.hi_inclusive && amt == r.amount_hi)) return false;
  return true;
}

uint8_t eval_pol(const bvm_smt_policy_t& p, uint32_t tool, uint32_t role_bit,
                 double amt, uint32_t taint_bit) {
  const uint32_t n = p.rule_count <= BVM_SMT_MAX_RULES ? p.rule_count : BVM_SMT_MAX_RULES;
  if (p.mode == BVM_SMT_FIRST_MATCH) {
    for (uint32_t i = 0; i < n; ++i) {
      if (rule_matches(p.rules[i], tool, role_bit, amt, taint_bit)) return p.rules[i].verdict;
    }
    return p.default_verdict;
  }
  bool saw_allow = false, saw_approve = false;
  for (uint32_t i = 0; i < n; ++i) {
    if (!rule_matches(p.rules[i], tool, role_bit, amt, taint_bit)) continue;
    if (p.rules[i].verdict == BVM_SMT_DENY) return BVM_SMT_DENY;
    if (p.rules[i].verdict == BVM_SMT_REQUIRE_APPROVAL) saw_approve = true;
    else saw_allow = true;
  }
  if (saw_approve) return BVM_SMT_REQUIRE_APPROVAL;
  return saw_allow ? static_cast<uint8_t>(BVM_SMT_ALLOW) : p.default_verdict;
}

uint8_t eval_stack(const bvm_smt_policy_t& org, const bvm_smt_policy_t& dept,
                   const bvm_smt_policy_t& agent, uint32_t tool, uint32_t role_bit,
                   double amt, uint32_t taint_bit) {
  const uint8_t vo = eval_pol(org, tool, role_bit, amt, taint_bit);
  const uint8_t vd = eval_pol(dept, tool, role_bit, amt, taint_bit);
  const uint8_t va = eval_pol(agent, tool, role_bit, amt, taint_bit);
  if (vo == BVM_SMT_DENY || vd == BVM_SMT_DENY || va == BVM_SMT_DENY) return BVM_SMT_DENY;
  if (vo == BVM_SMT_REQUIRE_APPROVAL || vd == BVM_SMT_REQUIRE_APPROVAL || va == BVM_SMT_REQUIRE_APPROVAL) {
    return BVM_SMT_REQUIRE_APPROVAL;
  }
  return BVM_SMT_ALLOW;
}

struct Grid {
  std::vector<uint32_t> tools;
  std::vector<uint32_t> roles;
  std::vector<uint32_t> taints;
  std::vector<double> amounts;
};

void add_unique_u32(std::vector<uint32_t>& v, uint32_t x) {
  if (std::find(v.begin(), v.end(), x) == v.end()) v.push_back(x);
}

void collect_mask_reps(std::vector<uint32_t>& out, const std::vector<uint32_t>& masks) {
  // Exact Boolean atomization: pick one representative bit per distinct signature.
  // For 32-bit masks, collect all unioned bits plus one sentinel bit if any bit is uncovered.
  uint32_t used = 0;
  for (uint32_t m : masks) {
    if (m != BVM_SMT_WILDCARD) used |= m;
  }
  out.clear();
  for (uint32_t b = 0; b < 32u; ++b) {
    if (used & (1u << b)) out.push_back(1u << b);
  }
  // One representative outside all explicit masks
  for (uint32_t b = 0; b < 32u; ++b) {
    if ((used & (1u << b)) == 0u) {
      out.push_back(1u << b);
      break;
    }
  }
  if (out.empty()) out.push_back(1u);
}

void build_grid(const std::vector<const bvm_smt_policy_t*>& pols, Grid& g) {
  std::vector<uint32_t> role_masks, taint_masks;
  std::vector<double> pts;
  for (const auto* p : pols) {
    if (p == nullptr) continue;
    const uint32_t n = p->rule_count <= BVM_SMT_MAX_RULES ? p->rule_count : BVM_SMT_MAX_RULES;
    for (uint32_t i = 0; i < n; ++i) {
      const auto& r = p->rules[i];
      if (r.tool_id != BVM_SMT_WILDCARD) add_unique_u32(g.tools, r.tool_id);
      role_masks.push_back(r.role_mask);
      taint_masks.push_back(r.taint_mask);
      pts.push_back(r.amount_lo);
      pts.push_back(r.amount_hi);
    }
  }
  // Sentinel tool outside all explicit tool_ids
  uint32_t sentinel = 0x7fff0001u;
  while (std::find(g.tools.begin(), g.tools.end(), sentinel) != g.tools.end()) ++sentinel;
  g.tools.push_back(sentinel);
  collect_mask_reps(g.roles, role_masks);
  collect_mask_reps(g.taints, taint_masks);

  std::sort(pts.begin(), pts.end());
  pts.erase(std::unique(pts.begin(), pts.end()), pts.end());
  if (pts.empty()) {
    g.amounts.push_back(0.0);
    return;
  }
  g.amounts.push_back(pts.front() - 1.0);
  for (size_t i = 0; i < pts.size(); ++i) {
    g.amounts.push_back(pts[i]);
    if (i + 1 < pts.size()) {
      const double mid = 0.5 * (pts[i] + pts[i + 1]);
      if (mid > pts[i] && mid < pts[i + 1]) g.amounts.push_back(mid);
    }
  }
  g.amounts.push_back(pts.back() + 1.0);
}

}  // namespace

extern "C" {

BVM_API uint8_t bvm_smt_eval_point(const bvm_smt_policy_t* p, uint32_t tool_id,
                                   uint32_t role_bit, double amount, uint32_t taint_bit) {
  if (p == nullptr) return BVM_SMT_DENY;
  return eval_pol(*p, tool_id, role_bit, amount, taint_bit);
}

BVM_API int32_t bvm_smt_check_equiv(const bvm_smt_policy_t* a,
                                    const bvm_smt_policy_t* b,
                                    bvm_smt_equiv_report_t* out_report) {
  if (a == nullptr || b == nullptr || out_report == nullptr) return BVM_ERR_INVALID_ARG;
  std::memset(out_report, 0, sizeof(*out_report));
  Grid g;
  build_grid({a, b}, g);
  uint64_t checked = 0;
  for (uint32_t tool : g.tools) {
    for (uint32_t role : g.roles) {
      for (uint32_t taint : g.taints) {
        for (double amt : g.amounts) {
          ++checked;
          const uint8_t va = eval_pol(*a, tool, role, amt, taint);
          const uint8_t vb = eval_pol(*b, tool, role, amt, taint);
          if (va != vb) {
            out_report->equivalent = 0u;
            out_report->cells_checked = checked;
            out_report->witness = {1u, va, vb, 0u, tool, role, taint, amt};
            return BVM_OK;
          }
        }
      }
    }
  }
  out_report->equivalent = 1u;
  out_report->cells_checked = checked;
  return BVM_OK;
}

BVM_API int32_t bvm_smt_find_redundant(const bvm_smt_policy_t* p,
                                       bvm_smt_min_report_t* out_report) {
  if (p == nullptr || out_report == nullptr) return BVM_ERR_INVALID_ARG;
  if (p->rule_count > BVM_SMT_MAX_RULES) return BVM_ERR_INVALID_ARG;
  std::memset(out_report, 0, sizeof(*out_report));
  out_report->original_count = p->rule_count;
  for (uint32_t i = 0; i < p->rule_count; ++i) {
    bvm_smt_policy_t reduced{};
    reduced.mode = p->mode;
    reduced.default_verdict = p->default_verdict;
    for (uint32_t j = 0; j < p->rule_count; ++j) {
      if (j != i) reduced.rules[reduced.rule_count++] = p->rules[j];
    }
    bvm_smt_equiv_report_t rep{};
    bvm_smt_check_equiv(p, &reduced, &rep);
    if (rep.equivalent) {
      out_report->is_redundant[i] = 1u;
      ++out_report->redundant_count;
    }
  }
  return BVM_OK;
}

BVM_API int32_t bvm_smt_check_non_escalation(const bvm_smt_policy_t* org,
                                             const bvm_smt_policy_t* dept,
                                             const bvm_smt_policy_t* agent,
                                             bvm_smt_equiv_report_t* out_report) {
  if (org == nullptr || dept == nullptr || agent == nullptr || out_report == nullptr) {
    return BVM_ERR_INVALID_ARG;
  }
  std::memset(out_report, 0, sizeof(*out_report));
  Grid g;
  build_grid({org, dept, agent}, g);
  uint64_t checked = 0;
  for (uint32_t tool : g.tools) {
    for (uint32_t role : g.roles) {
      for (uint32_t taint : g.taints) {
        for (double amt : g.amounts) {
          ++checked;
          const uint8_t vo = eval_pol(*org, tool, role, amt, taint);
          const uint8_t vs = eval_stack(*org, *dept, *agent, tool, role, amt, taint);
          if (vs > vo) {
            out_report->equivalent = 0u;
            out_report->cells_checked = checked;
            out_report->witness = {1u, vo, vs, 0u, tool, role, taint, amt};
            return BVM_OK;
          }
        }
      }
    }
  }
  out_report->equivalent = 1u;
  out_report->cells_checked = checked;
  return BVM_OK;
}

}  // extern "C"
