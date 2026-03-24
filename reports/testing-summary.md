# SafeQR Testing Summary

Generated: 2026-03-03

## Важно про метрики
- Для оценки качества детекта фишинга основными считаются: `F1`, `Recall`, `Precision`, `FPR`, `FNR`, `Balanced Accuracy`, `MCC`.
- `Accuracy` приведён как вторичный показатель и не используется как главный критерий (из-за дисбаланса классов).

## Unit / Smoke tests
- Report: `reports/offline-unit-report.json`
- Result: 27/27 passed (100%)

## Benchmark A (production-like OpenPhish cache, 10k)
- Summary JSON: `reports/offline-benchmark-10k-summary-openphish-prod-10k.json`
- Detailed CSV (Excel-ready): `reports/offline-benchmark-10k-results-openphish-prod-10k.csv`
- Dataset size: 10000 URLs (300 malicious OpenPhish, 9700 benign Umbrella)
- F1 (malicious): 83.10%
- Recall (TPR): 100.00%
- Precision (PPV): 71.09%
- FPR: 1.26%
- FNR: 0.00%
- Balanced Accuracy: 99.37%
- MCC: 0.838
- Errors per 100 URLs: 1.22
- Accuracy (secondary): 98.78%
- Confusion: TP=300, TN=9578, FP=122, FN=0

## Benchmark B (hard mixed malicious set)
- Summary JSON: `reports/offline-benchmark-10k-summary-mixed-tuned.json`
- Detailed CSV (Excel-ready): `reports/offline-benchmark-10k-results-mixed-tuned.csv`
- Dataset size: 10000 URLs (5000 malicious OpenPhish+URLhaus, 5000 benign Umbrella)
- F1 (malicious): 89.56%
- Recall (TPR): 82.18%
- Precision (PPV): 98.40%
- FPR: 1.34%
- FNR: 17.82%
- Balanced Accuracy: 90.42%
- MCC: 0.820
- Errors per 100 URLs: 9.58
- Accuracy (secondary): 90.42%
- Confusion: TP=4109, TN=4933, FP=67, FN=891

## Notes
- Benchmark A reflects demo mode where OpenPhish offline cache is warmed up.
- Benchmark B reflects stricter generalization to URLhaus payloads not guaranteed in OpenPhish cache.
