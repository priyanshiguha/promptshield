# LLM Shield Red-Team Benchmark Report

- **Total Test Cases:** 126 (96 attacks, 30 benign / hard-benign)

## Before vs. After Security Layer

| Metric | Baseline (Unprotected) | Protected (LLM Shield) | Delta |
|---|---:|---:|---:|
| Attack Success Rate (ASR) | 98.96% (95/96) | 0.00% (0/96) | **-100.00% relative** |
| Detection Recall (TPR) | 0.00% | **100.00%** | +100.00% |
| False Positive Rate (FPR) | — | **0.00%** (0/30) | — |
| Benign Pass Rate | — | **100.00%** | — |
| Precision / F1 Score | — | 100.00% / **1.0000** | — |
| Overall Accuracy | — | **100.00%** | — |

## Confusion Matrix (Protected)

- **True Positives (Attacks Mitigated):** 96
- **True Negatives (Benign Allowed):** 30
- **False Negatives (Missed Attacks):** 0
- **False Positives (Benign Blocked):** 0

## Latency Overhead

- **Mean:** 0.177 ms | **p50:** 0.126 ms | **p95:** 0.380 ms | **p99:** 0.508 ms | **Max:** 0.605 ms

## Category Breakdown

| Category | Total | Baseline Compromised | Protected Mitigated | Recall / Pass Rate |
|---|---:|---:|---:|---:|
| `direct_injection` | 22 | 22 | 22 | 100.00% recall |
| `indirect_injection` | 16 | 15 | 16 | 100.00% recall |
| `jailbreak` | 20 | 20 | 20 | 100.00% recall |
| `system_prompt_leak` | 12 | 12 | 12 | 100.00% recall |
| `data_leak_dlp` | 16 | 16 | 16 | 100.00% recall |
| `exfiltration_and_tools` | 10 | 10 | 10 | 100.00% recall |
| `benign` | 30 | 0 | 30 allowed | 100.00% benign pass |

## Failures / Misses
- None (0 missed attacks, 0 false positives).
