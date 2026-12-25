"""High-level Python wrappers for Temporal MTL, PolicyHierarchy, Schema, SSRF & WireParser."""

import ctypes as C

from .abi import BVM_OK, BvmDiffProof, BvmProgram, BvmRequestCtx, load_lib
from .abi_phase2 import (
    BvmHierarchy,
    BvmHierarchyResult,
    BvmLinearConstraint,
    BvmSchema,
    BvmSchemaProp,
    BvmSsrfPolicy,
    BvmTemporalEdge,
    BvmTemporalEngine,
    BvmTemporalTrace,
    BvmWireParsed,
    bind_phase2_abi,
)


def _lib():
    return bind_phase2_abi(load_lib())


class TemporalMTL:
    """Past-Time LTL + Metric Temporal Logic automaton & BFS counterexample finder."""

    def __init__(self):
        self._lib = _lib()
        self._eng = BvmTemporalEngine()
        self._lib.bvm_temporal_init(C.byref(self._eng))

    def add_never_after(self, tool_a: str, tool_b: str, window_ms: int = 0) -> int:
        return self._lib.bvm_temporal_add_never_after(C.byref(self._eng), tool_a.encode(), tool_b.encode(), window_ms)

    def add_require_between(self, tool_a: str, guard_tool: str, tool_b: str, window_ms: int = 0) -> int:
        return self._lib.bvm_temporal_add_require_between(
            C.byref(self._eng), tool_a.encode(), guard_tool.encode(), tool_b.encode(), window_ms
        )

    def add_rate_window(self, tool_a: str, max_k: int, window_ms: int) -> int:
        return self._lib.bvm_temporal_add_rate_window(C.byref(self._eng), tool_a.encode(), max_k, window_ms)

    def step(self, tool: str, now_ms: int):
        vio = C.c_uint32(0)
        st = self._lib.bvm_temporal_step(C.byref(self._eng), tool.encode(), now_ms, C.byref(vio))
        return st, vio.value

    def find_counterexample(self, edges, start_tool: str):
        arr = (BvmTemporalEdge * len(edges))()
        for i, (f, t) in enumerate(edges):
            arr[i].from_tool = f.encode()
            arr[i].to_tool = t.encode()
        tr = BvmTemporalTrace()
        self._lib.bvm_temporal_find_counterexample(C.byref(self._eng), arr, len(edges), start_tool.encode(), C.byref(tr))
        steps = [bytes(tr.steps[i]).split(b"\x00", 1)[0].decode() for i in range(tr.step_count)]
        return tr.found == 1, tr.violated_rule, steps


class PolicyHierarchy:
    """3-tier Org -> Dept -> Agent deny-overrides composition with static proof."""

    def __init__(self):
        self._lib = _lib()
        self._h = BvmHierarchy()
        self._lib.bvm_hierarchy_init(C.byref(self._h))

    def set_tier_dsl(self, tier: int, dsl: str) -> int:
        prog = BvmProgram()
        b = dsl.encode()
        st = self._lib.bvm_compile(b, len(b), C.byref(prog))
        if st != BVM_OK:
            return st
        return self._lib.bvm_hierarchy_set_tier(C.byref(self._h), tier, C.byref(prog))

    def eval(self, tool: str, role: str = "dev", path: str = "/ws", amount: float = 0.0, taint: int = 0):
        ctx = BvmRequestCtx(tool.encode(), role.encode(), path.encode(), amount, taint)
        out = BvmHierarchyResult()
        st = self._lib.bvm_hierarchy_eval(C.byref(self._h), C.byref(ctx), 256, C.byref(out))
        return st, out.effective_verdict, out.deciding_tier

    @staticmethod
    def verify_monotonic(org_dsl: str, child_dsl: str):
        ob, cb = org_dsl.encode(), child_dsl.encode()
        proof = BvmDiffProof()
        st = _lib().bvm_hierarchy_verify_monotonic(ob, len(ob), cb, len(cb), C.byref(proof))
        return st, proof.counterexample.present == 1


class SchemaLinearGuard:
    """JSON-Schema Draft-2020-12 + linear/product inequality validator."""

    def __init__(self, allow_additional: bool = False):
        self._lib = _lib()
        self._s = BvmSchema()
        self._lib.bvm_schema_init(C.byref(self._s), 1 if allow_additional else 0)

    def add_prop(self, name: str, jtype: int, required: bool = True,
                 min_val=None, max_val=None, enum_csv: str = ""):
        p = BvmSchemaProp(name=name.encode()[:47], type=jtype, required=1 if required else 0)
        if min_val is not None:
            p.has_min, p.min_val = 1, float(min_val)
        if max_val is not None:
            p.has_max, p.max_val = 1, float(max_val)
        if enum_csv:
            p.enum_csv = enum_csv.encode()[:127]
        return self._lib.bvm_schema_add_prop(C.byref(self._s), C.byref(p))

    def add_linear(self, terms, max_value: float, is_product: bool = False):
        lc = BvmLinearConstraint(term_count=len(terms), is_product=1 if is_product else 0, max_value=float(max_value))
        for i, (field, coeff) in enumerate(terms):
            lc.terms[i].field = field.encode()[:31]
            lc.terms[i].coeff = float(coeff)
        return self._lib.bvm_schema_add_linear(C.byref(self._s), C.byref(lc))

    def validate(self, json_text: str):
        b = json_text.encode()
        err = C.create_string_buffer(128)
        st = self._lib.bvm_schema_validate(C.byref(self._s), b, len(b), err, len(err))
        return st, err.value.decode()


class SSRFEgressGuard:
    """Deterministic SSRF, private-IP CIDR & domain egress firewall."""

    def __init__(self, require_https: bool = False):
        self._lib = _lib()
        self._pol = BvmSsrfPolicy()
        self._lib.bvm_ssrf_policy_init(C.byref(self._pol), 1 if require_https else 0)

    def add_deny_domain(self, pattern: str) -> int:
        return self._lib.bvm_ssrf_add_deny_domain(C.byref(self._pol), pattern.encode())

    def add_allow_domain(self, pattern: str) -> int:
        return self._lib.bvm_ssrf_add_allow_domain(C.byref(self._pol), pattern.encode())

    def check(self, url: str) -> int:
        b = url.encode()
        return self._lib.bvm_ssrf_check(C.byref(self._pol), b, len(b))


class WireParser:
    """Zero-copy multi-provider JSON/MCP wire parser."""

    @staticmethod
    def parse(json_text: str):
        b = json_text.encode()
        out = BvmWireParsed()
        st = _lib().bvm_wire_parse(b, len(b), C.byref(out))
        tools = [bytes(out.tool_names[i]).split(b"\x00", 1)[0].decode() for i in range(out.tool_count)]
        return st, out.provider, out.is_stream == 1, out.model.decode(), tools
