# Artifact: Targeted Recovery, Limited Transfer (EASE 2027)

This repository contains the replication package for the empirical evaluation of Python vulnerability reachability. It has been anonymized for double-blind review.

## Repository Structure

- `cases/`: The 39 constructed test cases across the three evaluations (25 development, 10 focused, 4 higher-order). Note: `cert.pem` and `key.pem` files are synthetic test credentials, and `RQ2_TEST_SECRET_2018` is a dummy token for local testing.
- `analyzers/`: The exact source code snapshots of the analyzer evaluated in the paper.
  - `development_ablations/`: Contains the baseline, alias-only, dictionary-only, and combined configurations used for the 23-case development benchmark.
  - `frozen_candidate/`: The frozen `reachable-cve` candidate used for the 10-case focused evaluation.
- `results/`: Raw output data.
  - `development_predictions.csv`: Predictions from all 4 configurations on the 23 cases.
  - `focused_predictions.csv`: Predictions on the 10 prospective cases.
  - `runtime_validation.csv`: PyYAML marker execution results.
  - `requests_server_logs/`: Client/server logs verifying the HTTPS-to-HTTP header leak for all 9 Requests cases.
- `environment/`: Required dependency versions (Python 3.12, Requests 2.19.0, PyYAML 5.3.1).
- `artifact_probes/`: Minimal diagnostic scripts demonstrating the exact AST parsing boundaries described in the Discussion.

## Evaluation Notes
The higher-order diagnostic cases (callbacks, factories, partials) were inspected during development time to identify boundaries; they do not constitute an independent prospective evaluation.
