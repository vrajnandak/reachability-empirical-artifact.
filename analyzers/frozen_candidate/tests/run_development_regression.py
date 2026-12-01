import csv
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

repo = Path.cwd()
ablations = repo / "rq2_multicve/results/ablations/construct_resolution_2026-10-09/full_development_23case/ablation_predictions.csv"
canonical = repo / "rq2_multicve/results/upgraded_rq2/final_runtime_benchmark.csv"
analyzer = repo / "rq2_multicve/flowdev_reachable_cve"

def truth(value):
    return str(value).strip().lower() in {"1", "true", "yes"}

def kind(value):
    s = str(value).strip().upper().replace("-", "_").replace(" ", "_")
    if s == "VULNERABLE":
        return "vulnerable"
    if s in {"SAFE", "NEGATIVE", "NON_VULNERABLE", "NOT_VULNERABLE",
             "SAFE_CONTROL", "FIXED", "FIXED_CONTROL"}:
        return "safe"
    return "unknown"

try:
    with ablations.open(newline="") as f:
        recorded = [r for r in csv.DictReader(f) if r["variant"] == "both"]
    if len(recorded) != 23:
        raise RuntimeError(f"Expected 23 combined-patch cases, found {len(recorded)}")

    with canonical.open(newline="") as f:
        canonical_rows = list(csv.DictReader(f))
    canonical_index = {(r["package"], r["case"]): r for r in canonical_rows}

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = repo / "rq2_multicve/results" / f"experimental_flowdev_after_stressfix_{stamp}"
    outdir.mkdir(parents=True, exist_ok=False)
    rawdir = outdir / "raw"
    rawdir.mkdir()

    env = os.environ.copy()
    env["PYTHONPATH"] = str(analyzer.resolve())
    results = []

    for i, row in enumerate(recorded, 1):
        package, case = row["package"], row["case"]
        cve = row["target_cve"].strip()
        case_path = Path(row["case_path"])
        if not case_path.is_absolute():
            case_path = repo / case_path

        print(f"[{i:02d}/23] {package}/{case}", flush=True)

        record = {
            "package": package,
            "case": case,
            "ground_truth": row["ground_truth"],
            "target_cve": cve,
            "status": "",
            "target_record_found": False,
            "experimental_reachable": "",
            "recorded_combined_reachable": row["reachable"],
            "canonical_patched": canonical_index.get(
                (package, case), {}
            ).get("patched", ""),
            "matched_symbols": "",
            "error": "",
        }

        if not case_path.is_dir():
            record["status"] = "MISSING_CASE_DIRECTORY"
            record["error"] = str(case_path)
            results.append(record)
            print("  ERROR: case directory missing")
            continue

        cmd = [
            sys.executable, "-m", "reachable_cve.cli", "--log-text",
            "scan", str(case_path), "--format", "json", "--policy", "never",
        ]

        try:
            proc = subprocess.run(
                cmd, cwd=repo, env=env, text=True,
                capture_output=True, timeout=120,
            )
            (rawdir / f"{package}__{case}.json").write_text(proc.stdout)
            (rawdir / f"{package}__{case}.stderr").write_text(proc.stderr)

            if proc.returncode != 0:
                record["status"] = "CLI_ERROR"
                record["error"] = f"exit={proc.returncode}: {proc.stderr[-1000:]}"
                results.append(record)
                print("  ERROR: CLI failed")
                continue

            try:
                data = json.loads(proc.stdout)
            except Exception as exc:
                record["status"] = "INVALID_JSON"
                record["error"] = f"{exc}; {proc.stdout[-800:]}"
                results.append(record)
                print("  ERROR: invalid JSON")
                continue

            target = [
                f for f in data.get("findings", [])
                if cve in [str(x).strip() for x in (f.get("cve_ids") or [])]
            ]
            record["target_record_found"] = bool(target)
            record["experimental_reachable"] = any(
                bool(f.get("reachable")) for f in target
            )
            record["matched_symbols"] = ";".join(sorted({
                str(f["matched_symbol"])
                for f in target if f.get("matched_symbol")
            }))
            record["status"] = "OK" if target else "NO_TARGET_CVE_RECORD"
            results.append(record)
            print(
                f"  record={bool(target)}, "
                f"reachable={record['experimental_reachable']}, "
                f"status={record['status']}",
                flush=True,
            )

        except subprocess.TimeoutExpired:
            record["status"] = "TIMEOUT"
            record["error"] = "Scan exceeded 120 seconds"
            results.append(record)
            print("  ERROR: timeout")
        except Exception as exc:
            record["status"] = "ERROR"
            record["error"] = f"{type(exc).__name__}: {exc}"
            results.append(record)
            print(f"  ERROR: {record['error']}")

    pred_path = outdir / "development_predictions.csv"
    with pred_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    tp = fn = fp = tn = 0
    unknown = errors = no_target = 0
    mismatch_combined = mismatch_canonical = 0

    for r in results:
        if r["status"] != "OK":
            errors += r["status"] not in {"NO_TARGET_CVE_RECORD"}
            no_target += r["status"] == "NO_TARGET_CVE_RECORD"
        k = kind(r["ground_truth"])
        if k == "unknown":
            unknown += 1
            continue
        if r["status"] != "OK":
            continue

        pred = truth(r["experimental_reachable"])
        if k == "vulnerable" and pred:
            tp += 1
        elif k == "vulnerable":
            fn += 1
        elif k == "safe" and pred:
            fp += 1
        else:
            tn += 1

        if pred != truth(r["recorded_combined_reachable"]):
            mismatch_combined += 1
        if r["canonical_patched"] != "" and pred != truth(r["canonical_patched"]):
            mismatch_canonical += 1

    sensitivity = 100 * tp / (tp + fn) if tp + fn else None
    specificity = 100 * tn / (tn + fp) if tn + fp else None
    summary = [
        ("cases", len(results)),
        ("scan_errors_or_timeouts", errors),
        ("cases_missing_target_cve_record", no_target),
        ("unknown_ground_truth", unknown),
        ("TP", tp), ("FN", fn), ("FP", fp), ("TN", tn),
        ("sensitivity_pct", f"{sensitivity:.2f}" if sensitivity is not None else "N/A"),
        ("specificity_pct", f"{specificity:.2f}" if specificity is not None else "N/A"),
        ("mismatches_vs_recorded_combined_patch", mismatch_combined),
        ("mismatches_vs_canonical_patched_column", mismatch_canonical),
    ]

    with (outdir / "development_summary.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metric", "value"])
        w.writerows(summary)

    print("\n===== REGRESSION SUMMARY =====")
    for k, v in summary:
        print(f"{k}: {v}")
    print(f"\nPredictions: {pred_path}")
    print(f"Summary: {outdir / 'development_summary.csv'}")
    print(f"Raw outputs: {rawdir}")

except Exception as exc:
    print(f"REGRESSION RUN STOPPED: {type(exc).__name__}: {exc}")
    print("The canonical benchmark was not modified.")
