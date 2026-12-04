"""Scale regressions found by the Windows CI smoke test (tests/windows/plan_smoke.py).

Real hives have keys with tens of thousands of values (SharedDLLs, Installer\\Folders,
FirewallRules). Per-value lookups against the target made the SOFTWARE build quadratic:
more than 8 minutes on a CI runner's SOFTWARE. These run in about a second each; the
bounds only catch a return to quadratic behavior.
"""
import time

from x2x.core.paths import WinEnv
from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import REG_DWORD, Hive, write_hive
from x2x.hive.tree import MemKey, Overlay
from x2x.plan.software import SoftwareBuild

TS = 0x01DB000000000000
N = 30000


def _hive(n_base: int, n_src: int) -> tuple[Hive, Hive]:
    def build(n):
        root = MemKey("ROOT", timestamp=TS)
        k = root.ensure("Microsoft").ensure("Windows").ensure("CurrentVersion").ensure("SharedDLLs")
        for i in range(n):
            k.set_value(f"C:\\Program Files\\App{i % 300}\\lib{i}.dll", REG_DWORD, (1).to_bytes(4, "little"))
        return Hive(write_hive(root, timestamp=TS))
    return build(n_base), build(n_src)


def _rw():
    return PathRewriter({"C:\\Program Files": "C:\\Program Files (x86)"}, WinEnv.defaults_x86())


def test_big_key_against_the_target_is_linear():
    _, src = _hive(0, N)
    t = time.time()
    out, rep = SoftwareBuild(src.root, Overlay(src.root), rewriter=_rw(), timestamp=TS).run()
    assert time.time() - t < 20 and rep["existing_values_not_carried"] == 0


def test_big_key_with_new_values_against_a_baseline_is_linear():
    base, src = _hive(N // 2, N)
    t = time.time()
    out, rep = SoftwareBuild(src.root, base.root, baseline_root=base.root, rewriter=_rw(), timestamp=TS).run()
    assert time.time() - t < 20
    assert sum(1 for o in rep["ops"] if o["op"] == "set_value") == N // 2
