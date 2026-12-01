"""Extended indirect-call stress tests using a synthetic CVE fixture only."""
import csv
import tempfile
from pathlib import Path

from reachable_cve.engine import scan
from reachable_cve.vulndb import VulnRecord

CASES = {
    "callback_keyword_unsafe": (True, """
import yaml
def dispatch(loader):
    return loader("payload", Loader=yaml.Loader)
dispatch(loader=yaml.load)
"""),
    "callback_keyword_safe": (False, """
import yaml
def dispatch(loader):
    return loader("payload")
dispatch(loader=yaml.safe_load)
"""),
    "callback_second_positional": (True, """
import yaml
def dispatch(unused, loader):
    return loader("payload", Loader=yaml.Loader)
dispatch("unused", yaml.load)
"""),
    "callback_local_alias_inside_receiver": (True, """
import yaml
def dispatch(loader):
    selected = loader
    return selected("payload", Loader=yaml.Loader)
dispatch(yaml.load)
"""),
    "factory_returns_local_alias": (True, """
import yaml
def make_loader():
    selected = yaml.load
    return selected
loader = make_loader()
loader("payload", Loader=yaml.Loader)
"""),
    "factory_module_import_alias": (True, """
import yaml as y
def make_loader():
    return y.load
loader = make_loader()
loader("payload", Loader=y.Loader)
"""),
    "partial_imported_alias": (True, """
import yaml
from functools import partial as bind
loader = bind(yaml.load, Loader=yaml.Loader)
loader("payload")
"""),
    "partial_module_alias": (True, """
import yaml
import functools as ft
loader = ft.partial(yaml.load, Loader=yaml.Loader)
loader("payload")
"""),
    "partial_underlying_import_alias": (True, """
from yaml import load as unsafe_load
from functools import partial
loader = partial(unsafe_load, Loader=object)
loader("payload")
"""),
    "partial_safe_imported_alias": (False, """
import yaml
from functools import partial as bind
loader = bind(yaml.safe_load)
loader("payload")
"""),
    "partial_unused_still_safe": (False, """
import yaml
from functools import partial
loader = partial(yaml.load, Loader=yaml.Loader)
print("not invoked")
"""),
    "class_attribute_unsafe_loader": (True, """
import yaml
class Reader:
    def __init__(self):
        self.loader = yaml.load
    def read(self):
        return self.loader("payload", Loader=yaml.Loader)
Reader().read()
"""),
}


def main():
    root = Path.cwd()
    outdir = root / "rq2_multicve/results/experimental_flowdev_20261010_122501"
    outdir.mkdir(parents=True, exist_ok=True)
    out_csv = outdir / "indirect_call_stress_results_after_fix.csv"

    vuln = VulnRecord(
        osv_id="TEST-HARNESS-CVE-2020-14343",
        cve_ids=["CVE-2020-14343"],
        package="PyYAML",
        installed_version="5.3.1",
        summary="Synthetic static reachability fixture; not OSV validation",
        cvss=9.8,
        epss=None,
        in_kev=False,
        vulnerable_symbols=["yaml.load"],
    )

    rows = []
    tp = fn = fp = tn = 0

    with tempfile.TemporaryDirectory(prefix="flowdev_stress_after_fix_") as td:
        temp_root = Path(td)
        for name, (expected, source) in CASES.items():
            case_dir = temp_root / name
            case_dir.mkdir()
            (case_dir / "app.py").write_text(source.strip() + "\n")
            try:
                result = scan(case_dir, vulns=[vuln])
                finding = result.findings[0]
                actual = bool(finding.reach.reachable)
                passed = actual == expected

                if expected and actual:
                    tp += 1
                elif expected and not actual:
                    fn += 1
                elif not expected and actual:
                    fp += 1
                else:
                    tn += 1

                rows.append({
                    "case": name,
                    "expected_reachable": expected,
                    "actual_reachable": actual,
                    "passed": passed,
                    "matched_symbol": finding.reach.matched_symbol or "",
                    "path": " -> ".join(finding.reach.path),
                    "error": "",
                })
                print(
                    f"{name}: expected={expected}, actual={actual}, "
                    f"{'PASS' if passed else 'FAIL'}"
                )
            except Exception as exc:
                rows.append({
                    "case": name,
                    "expected_reachable": expected,
                    "actual_reachable": "",
                    "passed": False,
                    "matched_symbol": "",
                    "path": "",
                    "error": f"{type(exc).__name__}: {exc}",
                })
                print(f"{name}: ERROR {type(exc).__name__}: {exc}")

    with out_csv.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    passed = sum(row["passed"] is True for row in rows)
    print("\n===== AFTER-FIX STRESS SUMMARY =====")
    print(f"Cases: {len(rows)}")
    print(f"Passed: {passed}/{len(rows)}")
    print(f"TP={tp}, FN={fn}, FP={fp}, TN={tn}")
    print("Failed:", [row["case"] for row in rows if not row["passed"]])
    print("CSV:", out_csv)

    if passed != len(rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
