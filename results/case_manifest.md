# Alias and Dictionary Held-out Evaluation — Final Evidence Manifest

Created: 2026-11-16T22:15:33+05:30

## Evaluation scope

- Target: CVE-2020-14343
- Package: PyYAML 5.3.1
- Cases: 10 constructed cases
- Callable aliases: 3 vulnerable, 2 safe
- Constant-key dictionaries: 3 vulnerable, 2 safe
- Runtime ground truth: validated before analyzer prediction comparison
- Baseline: reachable-cve 0.3.0
- Candidate: frozen flowdev combined configuration

## Protocol

- Amendment: results/independent_eval_prereg_20261010_v1/AMENDMENT_v3.md
- SHA-256: 8f9949c40dcbf776f62dead5a33f24a30e97ce6d70cb095361b5057abe9f18bd
- Original preregistration and Amendment v2 remain unchanged.
- This focused evaluation is an explicitly scoped add-on; it does not satisfy the original multi-package, multi-CVE targets.

## Frozen analyzer

- Snapshot: results/frozen_flowdev_after_stressfix_20261010/reachable_cve
- Freeze record: results/heldout_freeze_20261116/corrected_analyzer_freeze.txt
- Freeze record SHA-256: 8f19a6a5a58a22f514a367bb85a3cec9e47ecdf0ac9784465bae840c28fd9a7f
- All 16 active analyzer source checksums were verified successfully on 2026-11-16.

## Results

- Baseline: TP=0, FN=6, FP=0, TN=4
- Frozen candidate: TP=4, FN=2, FP=0, TN=4
- Baseline sensitivity: 0.0%
- Frozen sensitivity: 66.7%
- Specificity: 100% on four safe controls for both configurations.
- Callable alias frozen sensitivity: 2/3.
- Constant-key dictionary frozen sensitivity: 2/3.

## Interpretation limits

- One CVE and one package.
- Constructed cases, not a representative sample of Python repositories.
- Small per-mechanism sample sizes.
- Results support improvement on these selected patterns, not universal alias or dictionary resolution.
- The two frozen-candidate false negatives are retained and reported.

## Evidence integrity

- Runtime validation: 10/10 PASS.
- Vulnerable marker execution: 6/6.
- Safe payload rejection without marker: 4/4.
- Source hashes: 10/10 consistent.
- Ground-truth labels: 10/10 consistent.
- Baseline and frozen scan JSON: 20/20 consistent.
- Duplicate OSV records for the same CVE are counted once per case.

## Evidence files

- evidence/runtime_validation.csv
- evidence/case_level_predictions.csv
- evidence/metrics_summary.txt
- evidence/runtime/
- evidence/baseline_scan/
- evidence/frozen_scan/

All case source files, runtime evidence, scan outputs, and summary files are checksummed in SHA256SUMS.txt.
