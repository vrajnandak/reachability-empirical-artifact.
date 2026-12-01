"""Repeatable static reachability regression for indirect-call constructs.

Uses a synthetic CVE record. Does not execute generated applications or query OSV.
Run with PYTHONPATH pointing to the experimental analyzer.
"""
import csv
import tempfile
from pathlib import Path

from reachable_cve.engine import scan
from reachable_cve.vulndb import VulnRecord

CASES = {
    "callback_direct": (True, """
import yaml
def dispatch(loader):
    return loader("payload", Loader=yaml.Loader)
dispatch(yaml.load)
"""),
    "callback_import_alias": (True, """
import yaml
from yaml import load as unsafe_load
def dispatch(loader):
    return loader("payload", Loader=yaml.Loader)
dispatch(unsafe_load)
"""),
    "callback_safe": (False, """
import yaml
def dispatch(loader):
    return loader("payload")
dispatch(yaml.safe_load)
"""),
    "factory_direct": (True, """
import yaml
def make_loader():
    return yaml.load
loader = make_loader()
loader("payload", Loader=yaml.Loader)
"""),
    "factory_import_alias": (True, """
import yaml
from yaml import load as unsafe_load
def make_loader():
    return unsafe_load
loader = make_loader()
loader("payload", Loader=yaml.Loader)
"""),
    "factory_safe": (False, """
import yaml
def make_loader():
    return yaml.safe_load
loader = make_loader()
loader("payload")
"""),
    "partial_imported": (True, """
import yaml
from functools import partial
loader = partial(yaml.load, Loader=yaml.Loader)
loader("payload")
"""),
    "partial_qualified": (True, """
import yaml
import functools
loader = functools.partial(yaml.load, Loader=yaml.Loader)
loader("payload")
"""),
    "partial_safe": (False, """
import yaml
import functools
loader = functools.partial(yaml.safe_load)
loader("payload")
"""),
    "partial_unused": (False, """
import yaml
from functools import partial
loader = partial(yaml.load, Loader=yaml.Loader)
print("loader created but never invoked")
"""),
}


def main():
    project = Path(__file__).resolve().parents[2]
    output_dir = project / (
        "rq2_multicve/results/experimental_flowdev_20261010_122501"
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    output_csv = output_dir / "source_construct_matrix.csv"

    vuln = VulnRecord(
        osv_id="TEST-HARNESS-CVE-2020-14343",
        cve_ids=["CVE-2020-14343"],
        package="PyYAML",
        installed_version="5.3.1",
        summary="Synthetic fixture for static reachability testing only",
        cvss=9.8,
        epss=None,
        in_kev=False,
        vulnerable_symbols=["yaml.load"],
    )

    rows = []
    tp = fn = fp = tn = 0

    with tempfile.TemporaryDirectory(prefix="flowdev_matrix_") as temp:
        temp = Path(temp)

        for name, (expected, source) in CASES.items():
            case_dir = temp / name
            case_dir.mkdir()
            (case_dir / "app.py").write_text(source.strip() + "\n")

            try:
                result = scan(case_dir, vulns=[vuln])
                if not result.findings:
                    raise RuntimeError("No finding returned for injected fixture")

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
                    "matched_symbol": finding.reach.matched_symbol or "",
                    "path": " -> ".join(finding.reach.path),
                    "taint_reason": finding.reach.taint_reason or "",
                    "passed": passed,
                    "error": "",
                })
            except Exception as exc:
                rows.append({
                    "case": name,
                    "expected_reachable": expected,
                    "actual_reachable": "",
                    "matched_symbol": "",
                    "path": "",
                    "taint_reason": "",
                    "passed": False,
                    "error": f"{type(exc).__name__}: {exc}",
                })

    with output_csv.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    passed = sum(row["passed"] is True for row in rows)
    total = len(rows)

    print(f"Cases: {total}")
    print(f"Passed: {passed}/{total}")
    print(f"TP={tp}, FN={fn}, FP={fp}, TN={tn}")
    print(f"Sensitivity: {100 * tp / (tp + fn):.2f}%")
    print(f"Specificity: {100 * tn / (tn + fp):.2f}%")
    print(f"CSV: {output_csv}")
    for row in rows:
        print(
            f"{row['case']}: "
            f"{'PASS' if row['passed'] else 'FAIL'}"
            + (f" ({row['error']})" if row["error"] else "")
        )

    if passed != total:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
