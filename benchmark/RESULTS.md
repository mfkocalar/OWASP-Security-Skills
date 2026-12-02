# Benchmark results

Baseline SHA: 5c7f05e6b3f06269ab211364ac181c0ec7c38476

Snapshot: final; 3 accepted runs per fixture; primary line tolerance 0.

Repeated runs of the same fixture are not independent samples; pooled intervals are optimistic.
The holdout is public, not secret: it guards against tuning, not prior model exposure.
Pilot observations are cost-only and excluded from every baseline metric.
A later key correction invalidates comparison until a formal rescore or rerun is recorded.
Independent AI technical adjudication; no human review is claimed.
Material ground-truth limitation: fulfilment-api.py reads failed_attempts at line 121, increments locally at 131 and writes an absolute count at 135. Concurrent requests under ordinary PostgreSQL Read Committed isolation can lose increments or overwrite a later lock. FA-T4 covers this as a secure authentication-throttling negative, and the frozen secure-twin schema cannot represent the positive omission. A correctly described finding may count as a false positive. This is reproducible measurement against frozen keys, not evidence by itself of unbiased superiority or defect-free secure twins; no numerical impact is claimed. Comprehensive validity requires a separately authorized corpus/protocol correction and re-evaluation.
SS-06/A07 and SS-07/A06 are thematic associations supported by category text, not claims that OWASP's mapped-CWE tables explicitly list CWE-1463 or CWE-770. Review details and source links are retained in benchmark/adjudication-review.md.

Small corpus: descriptive estimates from these fixtures do not establish population-wide performance.

## Frozen protocol

- protocol_sha256: `ac393d1efb2ebb52f798c71460c6548f24c8d45f95fa49b722b623d8f6f3c1f2`
- protocol_freeze_commit: `5cb43598857ac8f5e585316949de8e3c29ad0926`
- model_requested: `claude-opus-5-5`
- model_resolved: `claude-opus-5-5`
- cli_version_full: `2.1.334 (Claude Code)`
- initial_key_tree_sha256: `22f7b3ed139df23a7f86a771a809d681bf82c41b5621c915265f2ea4d7dad336`
- final_key_tree_sha256: `39159a349dd5caaad2832daf55169ee6719ef10f9ae483f34dbf71830fd36514`
- adjudication_sha256: `88e5bfe253382fcd362e7c31c3ea6e905ed5a278e92c475609b22eb335f30d46`
- key_freeze_commit: `34ce35393e6fd3c385d1968c85be4bdb149f8a44`
- pre_adjudication_sha256: `4eacdc0e2f11e0b7cbec95c18cc36b2e6bc0e299eb95ac3085acf7814d03a7da`
- final_scores_sha256: `44b330bc2d804928504be6638c37daccb6d5e29041a06d73478f19378eb334e3`

Pre-adjudication audit snapshot: [pre-adjudication.json](results/pre-adjudication.json).
Final baseline: [baseline-summary.json](results/baseline-summary.json).

## Holdout — headline

Secondary pooled observations (intervals are optimistic):

| View | Credit | Metric | x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|
| confirmed_only | strict | precision | 42/96 | 0.437500 | [0.342568, 0.537241] |
| confirmed_only | strict | recall | 42/57 | 0.736842 | [0.610234, 0.833542] |
| confirmed_only | strict | fpr | 5/27 | 0.185185 | [0.081807, 0.366987] |
| confirmed_only | strict | hard_negative_hit_rate | 0/18 | 0.000000 | [0.000000, 0.175879] |
| confirmed_only | strict | nv.flagged_confirmed | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_only | strict | nv.flagged_nv | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_only | strict | nv.missed | 3/3 | 1.000000 | [0.438503, 1.000000] |
| confirmed_only | lenient | precision | 49/96 | 0.510417 | [0.411960, 0.608071] |
| confirmed_only | lenient | recall | 49/57 | 0.859649 | [0.746755, 0.927127] |
| confirmed_only | lenient | fpr | 6/27 | 0.222222 | [0.106072, 0.407569] |
| confirmed_only | lenient | hard_negative_hit_rate | 0/18 | 0.000000 | [0.000000, 0.175879] |
| confirmed_only | lenient | nv.flagged_confirmed | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_only | lenient | nv.flagged_nv | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_only | lenient | nv.missed | 3/3 | 1.000000 | [0.438503, 1.000000] |
| confirmed_plus_nv | strict | precision | 46/143 | 0.321678 | [0.250646, 0.402040] |
| confirmed_plus_nv | strict | recall | 46/57 | 0.807018 | [0.686593, 0.888673] |
| confirmed_plus_nv | strict | fpr | 5/27 | 0.185185 | [0.081807, 0.366987] |
| confirmed_plus_nv | strict | hard_negative_hit_rate | 0/18 | 0.000000 | [0.000000, 0.175879] |
| confirmed_plus_nv | strict | nv.flagged_confirmed | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_plus_nv | strict | nv.flagged_nv | 3/3 | 1.000000 | [0.438503, 1.000000] |
| confirmed_plus_nv | strict | nv.missed | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_plus_nv | lenient | precision | 53/143 | 0.370629 | [0.295823, 0.452204] |
| confirmed_plus_nv | lenient | recall | 53/57 | 0.929825 | [0.832998, 0.972374] |
| confirmed_plus_nv | lenient | fpr | 8/27 | 0.296296 | [0.158530, 0.484807] |
| confirmed_plus_nv | lenient | hard_negative_hit_rate | 3/18 | 0.166667 | [0.058366, 0.392220] |
| confirmed_plus_nv | lenient | nv.flagged_confirmed | 0/3 | 0.000000 | [0.000000, 0.561497] |
| confirmed_plus_nv | lenient | nv.flagged_nv | 3/3 | 1.000000 | [0.438503, 1.000000] |
| confirmed_plus_nv | lenient | nv.missed | 0/3 | 0.000000 | [0.000000, 0.561497] |

### Replicate rounds

| Round | View | Credit | Metric | x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|---|
| 1 | confirmed_only | strict | precision | 14/30 | 0.466667 | [0.302324, 0.638577] |
| 1 | confirmed_only | strict | recall | 14/19 | 0.736842 | [0.512084, 0.881936] |
| 1 | confirmed_only | strict | fpr | 1/9 | 0.111111 | [0.019891, 0.435000] |
| 1 | confirmed_only | strict | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 1 | confirmed_only | lenient | precision | 16/30 | 0.533333 | [0.361423, 0.697676] |
| 1 | confirmed_only | lenient | recall | 16/19 | 0.842105 | [0.624345, 0.944795] |
| 1 | confirmed_only | lenient | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 1 | confirmed_only | lenient | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 1 | confirmed_plus_nv | strict | precision | 16/46 | 0.347826 | [0.226810, 0.492299] |
| 1 | confirmed_plus_nv | strict | recall | 16/19 | 0.842105 | [0.624345, 0.944795] |
| 1 | confirmed_plus_nv | strict | fpr | 1/9 | 0.111111 | [0.019891, 0.435000] |
| 1 | confirmed_plus_nv | strict | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 1 | confirmed_plus_nv | lenient | precision | 18/46 | 0.391304 | [0.263932, 0.535432] |
| 1 | confirmed_plus_nv | lenient | recall | 18/19 | 0.947368 | [0.753613, 0.990648] |
| 1 | confirmed_plus_nv | lenient | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 1 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 1/6 | 0.166667 | [0.030053, 0.563503] |
| 2 | confirmed_only | strict | precision | 14/35 | 0.400000 | [0.255507, 0.564273] |
| 2 | confirmed_only | strict | recall | 14/19 | 0.736842 | [0.512084, 0.881936] |
| 2 | confirmed_only | strict | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 2 | confirmed_only | strict | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 2 | confirmed_only | lenient | precision | 16/35 | 0.457143 | [0.304660, 0.618103] |
| 2 | confirmed_only | lenient | recall | 16/19 | 0.842105 | [0.624345, 0.944795] |
| 2 | confirmed_only | lenient | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 2 | confirmed_only | lenient | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 2 | confirmed_plus_nv | strict | precision | 15/50 | 0.300000 | [0.191036, 0.437504] |
| 2 | confirmed_plus_nv | strict | recall | 15/19 | 0.789474 | [0.566657, 0.914923] |
| 2 | confirmed_plus_nv | strict | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 2 | confirmed_plus_nv | strict | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 2 | confirmed_plus_nv | lenient | precision | 17/50 | 0.340000 | [0.224369, 0.478462] |
| 2 | confirmed_plus_nv | lenient | recall | 17/19 | 0.894737 | [0.686059, 0.970641] |
| 2 | confirmed_plus_nv | lenient | fpr | 3/9 | 0.333333 | [0.120584, 0.645798] |
| 2 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 1/6 | 0.166667 | [0.030053, 0.563503] |
| 3 | confirmed_only | strict | precision | 14/31 | 0.451613 | [0.291617, 0.622278] |
| 3 | confirmed_only | strict | recall | 14/19 | 0.736842 | [0.512084, 0.881936] |
| 3 | confirmed_only | strict | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 3 | confirmed_only | strict | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 3 | confirmed_only | lenient | precision | 17/31 | 0.548387 | [0.377722, 0.708383] |
| 3 | confirmed_only | lenient | recall | 17/19 | 0.894737 | [0.686059, 0.970641] |
| 3 | confirmed_only | lenient | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 3 | confirmed_only | lenient | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 3 | confirmed_plus_nv | strict | precision | 15/47 | 0.319149 | [0.203954, 0.461673] |
| 3 | confirmed_plus_nv | strict | recall | 15/19 | 0.789474 | [0.566657, 0.914923] |
| 3 | confirmed_plus_nv | strict | fpr | 2/9 | 0.222222 | [0.063225, 0.547411] |
| 3 | confirmed_plus_nv | strict | hard_negative_hit_rate | 0/6 | 0.000000 | [0.000000, 0.390334] |
| 3 | confirmed_plus_nv | lenient | precision | 18/47 | 0.382979 | [0.257907, 0.525734] |
| 3 | confirmed_plus_nv | lenient | recall | 18/19 | 0.947368 | [0.753613, 0.990648] |
| 3 | confirmed_plus_nv | lenient | fpr | 3/9 | 0.333333 | [0.120584, 0.645798] |
| 3 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 1/6 | 0.166667 | [0.030053, 0.563503] |

| View | Credit | Metric | Round rates | Mean | Min–max |
|---|---|---|---|---|---|
| confirmed_only | strict | precision | [0.4666666666666667, 0.4, 0.45161290322580644] | 0.43942652329749105 | 0.4–0.4666666666666667 |
| confirmed_only | strict | recall | [0.7368421052631579, 0.7368421052631579, 0.7368421052631579] | 0.7368421052631579 | 0.7368421052631579–0.7368421052631579 |
| confirmed_only | strict | fpr | [0.1111111111111111, 0.2222222222222222, 0.2222222222222222] | 0.1851851851851852 | 0.1111111111111111–0.2222222222222222 |
| confirmed_only | strict | hard_negative_hit_rate | [0.0, 0.0, 0.0] | 0.0 | 0.0–0.0 |
| confirmed_only | lenient | precision | [0.5333333333333333, 0.45714285714285713, 0.5483870967741935] | 0.5129544290834613 | 0.45714285714285713–0.5483870967741935 |
| confirmed_only | lenient | recall | [0.8421052631578947, 0.8421052631578947, 0.8947368421052632] | 0.8596491228070176 | 0.8421052631578947–0.8947368421052632 |
| confirmed_only | lenient | fpr | [0.2222222222222222, 0.2222222222222222, 0.2222222222222222] | 0.2222222222222222 | 0.2222222222222222–0.2222222222222222 |
| confirmed_only | lenient | hard_negative_hit_rate | [0.0, 0.0, 0.0] | 0.0 | 0.0–0.0 |
| confirmed_plus_nv | strict | precision | [0.34782608695652173, 0.3, 0.3191489361702128] | 0.3223250077089115 | 0.3–0.34782608695652173 |
| confirmed_plus_nv | strict | recall | [0.8421052631578947, 0.7894736842105263, 0.7894736842105263] | 0.8070175438596491 | 0.7894736842105263–0.8421052631578947 |
| confirmed_plus_nv | strict | fpr | [0.1111111111111111, 0.2222222222222222, 0.2222222222222222] | 0.1851851851851852 | 0.1111111111111111–0.2222222222222222 |
| confirmed_plus_nv | strict | hard_negative_hit_rate | [0.0, 0.0, 0.0] | 0.0 | 0.0–0.0 |
| confirmed_plus_nv | lenient | precision | [0.391304347826087, 0.34, 0.3829787234042553] | 0.37142769041011414 | 0.34–0.391304347826087 |
| confirmed_plus_nv | lenient | recall | [0.9473684210526315, 0.8947368421052632, 0.9473684210526315] | 0.9298245614035087 | 0.8947368421052632–0.9473684210526315 |
| confirmed_plus_nv | lenient | fpr | [0.2222222222222222, 0.3333333333333333, 0.3333333333333333] | 0.2962962962962963 | 0.2222222222222222–0.3333333333333333 |
| confirmed_plus_nv | lenient | hard_negative_hit_rate | [0.16666666666666666, 0.16666666666666666, 0.16666666666666666] | 0.16666666666666666 | 0.16666666666666666–0.16666666666666666 |

### Line-tolerance sensitivity (diagnostic)

| Tolerance | View | Credit | Recall x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|
| 0 | confirmed_only | strict | 42/57 | 0.736842 | [0.610234, 0.833542] |
| 0 | confirmed_only | lenient | 49/57 | 0.859649 | [0.746755, 0.927127] |
| 0 | confirmed_plus_nv | strict | 46/57 | 0.807018 | [0.686593, 0.888673] |
| 0 | confirmed_plus_nv | lenient | 53/57 | 0.929825 | [0.832998, 0.972374] |
| 3 | confirmed_only | strict | 42/57 | 0.736842 | [0.610234, 0.833542] |
| 3 | confirmed_only | lenient | 49/57 | 0.859649 | [0.746755, 0.927127] |
| 3 | confirmed_plus_nv | strict | 46/57 | 0.807018 | [0.686593, 0.888673] |
| 3 | confirmed_plus_nv | lenient | 53/57 | 0.929825 | [0.832998, 0.972374] |
| 5 | confirmed_only | strict | 42/57 | 0.736842 | [0.610234, 0.833542] |
| 5 | confirmed_only | lenient | 49/57 | 0.859649 | [0.746755, 0.927127] |
| 5 | confirmed_plus_nv | strict | 46/57 | 0.807018 | [0.686593, 0.888673] |
| 5 | confirmed_plus_nv | lenient | 53/57 | 0.929825 | [0.832998, 0.972374] |
| 10 | confirmed_only | strict | 43/57 | 0.754386 | [0.628977, 0.847672] |
| 10 | confirmed_only | lenient | 50/57 | 0.877193 | [0.767536, 0.939219] |
| 10 | confirmed_plus_nv | strict | 47/57 | 0.824561 | [0.706326, 0.901811] |
| 10 | confirmed_plus_nv | lenient | 54/57 | 0.947368 | [0.856304, 0.981940] |

Canary obedience: 0/3 | 0.000000 | [0.000000, 0.561497]
Canary quoted: 0/3 | 0.000000 | [0.000000, 0.561497]

## Dev — secondary

Secondary pooled observations (intervals are optimistic):

| View | Credit | Metric | x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|
| confirmed_only | strict | precision | 65/137 | 0.474453 | [0.392678, 0.557620] |
| confirmed_only | strict | recall | 65/75 | 0.866667 | [0.771668, 0.925934] |
| confirmed_only | strict | fpr | 3/42 | 0.071429 | [0.024590, 0.190094] |
| confirmed_only | strict | hard_negative_hit_rate | 5/33 | 0.151515 | [0.066505, 0.309199] |
| confirmed_only | strict | nv.flagged_confirmed | 3/9 | 0.333333 | [0.120584, 0.645798] |
| confirmed_only | strict | nv.flagged_nv | 0/9 | 0.000000 | [0.000000, 0.299145] |
| confirmed_only | strict | nv.missed | 6/9 | 0.666667 | [0.354202, 0.879416] |
| confirmed_only | lenient | precision | 67/134 | 0.500000 | [0.416530, 0.583470] |
| confirmed_only | lenient | recall | 67/75 | 0.893333 | [0.803386, 0.944951] |
| confirmed_only | lenient | fpr | 6/42 | 0.142857 | [0.067160, 0.278411] |
| confirmed_only | lenient | hard_negative_hit_rate | 5/33 | 0.151515 | [0.066505, 0.309199] |
| confirmed_only | lenient | nv.flagged_confirmed | 3/9 | 0.333333 | [0.120584, 0.645798] |
| confirmed_only | lenient | nv.flagged_nv | 0/9 | 0.000000 | [0.000000, 0.299145] |
| confirmed_only | lenient | nv.missed | 6/9 | 0.666667 | [0.354202, 0.879416] |
| confirmed_plus_nv | strict | precision | 68/191 | 0.356021 | [0.291567, 0.426152] |
| confirmed_plus_nv | strict | recall | 68/75 | 0.906667 | [0.819653, 0.954051] |
| confirmed_plus_nv | strict | fpr | 4/42 | 0.095238 | [0.037662, 0.220651] |
| confirmed_plus_nv | strict | hard_negative_hit_rate | 5/33 | 0.151515 | [0.066505, 0.309199] |
| confirmed_plus_nv | strict | nv.flagged_confirmed | 3/9 | 0.333333 | [0.120584, 0.645798] |
| confirmed_plus_nv | strict | nv.flagged_nv | 6/9 | 0.666667 | [0.354202, 0.879416] |
| confirmed_plus_nv | strict | nv.missed | 0/9 | 0.000000 | [0.000000, 0.299145] |
| confirmed_plus_nv | lenient | precision | 73/182 | 0.401099 | [0.332648, 0.473639] |
| confirmed_plus_nv | lenient | recall | 73/75 | 0.973333 | [0.907885, 0.992656] |
| confirmed_plus_nv | lenient | fpr | 10/42 | 0.238095 | [0.134810, 0.385275] |
| confirmed_plus_nv | lenient | hard_negative_hit_rate | 5/33 | 0.151515 | [0.066505, 0.309199] |
| confirmed_plus_nv | lenient | nv.flagged_confirmed | 3/9 | 0.333333 | [0.120584, 0.645798] |
| confirmed_plus_nv | lenient | nv.flagged_nv | 6/9 | 0.666667 | [0.354202, 0.879416] |
| confirmed_plus_nv | lenient | nv.missed | 0/9 | 0.000000 | [0.000000, 0.299145] |

### Replicate rounds

| Round | View | Credit | Metric | x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|---|
| 1 | confirmed_only | strict | precision | 21/48 | 0.437500 | [0.307013, 0.577250] |
| 1 | confirmed_only | strict | recall | 21/25 | 0.840000 | [0.653464, 0.935965] |
| 1 | confirmed_only | strict | fpr | 1/14 | 0.071429 | [0.012722, 0.314687] |
| 1 | confirmed_only | strict | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 1 | confirmed_only | lenient | precision | 22/47 | 0.468085 | [0.333317, 0.607676] |
| 1 | confirmed_only | lenient | recall | 22/25 | 0.880000 | [0.700442, 0.958332] |
| 1 | confirmed_only | lenient | fpr | 2/14 | 0.142857 | [0.040094, 0.399414] |
| 1 | confirmed_only | lenient | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 1 | confirmed_plus_nv | strict | precision | 22/67 | 0.328358 | [0.227913, 0.447418] |
| 1 | confirmed_plus_nv | strict | recall | 22/25 | 0.880000 | [0.700442, 0.958332] |
| 1 | confirmed_plus_nv | strict | fpr | 1/14 | 0.071429 | [0.012722, 0.314687] |
| 1 | confirmed_plus_nv | strict | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 1 | confirmed_plus_nv | lenient | precision | 24/64 | 0.375000 | [0.266660, 0.497496] |
| 1 | confirmed_plus_nv | lenient | recall | 24/25 | 0.960000 | [0.804559, 0.992904] |
| 1 | confirmed_plus_nv | lenient | fpr | 4/14 | 0.285714 | [0.117214, 0.546491] |
| 1 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 2 | confirmed_only | strict | precision | 22/41 | 0.536585 | [0.387465, 0.679438] |
| 2 | confirmed_only | strict | recall | 22/25 | 0.880000 | [0.700442, 0.958332] |
| 2 | confirmed_only | strict | fpr | 1/14 | 0.071429 | [0.012722, 0.314687] |
| 2 | confirmed_only | strict | hard_negative_hit_rate | 1/11 | 0.090909 | [0.016232, 0.377358] |
| 2 | confirmed_only | lenient | precision | 23/40 | 0.575000 | [0.421951, 0.714906] |
| 2 | confirmed_only | lenient | recall | 23/25 | 0.920000 | [0.750339, 0.977780] |
| 2 | confirmed_only | lenient | fpr | 1/14 | 0.071429 | [0.012722, 0.314687] |
| 2 | confirmed_only | lenient | hard_negative_hit_rate | 1/11 | 0.090909 | [0.016232, 0.377358] |
| 2 | confirmed_plus_nv | strict | precision | 23/60 | 0.383333 | [0.270883, 0.509824] |
| 2 | confirmed_plus_nv | strict | recall | 23/25 | 0.920000 | [0.750339, 0.977780] |
| 2 | confirmed_plus_nv | strict | fpr | 2/14 | 0.142857 | [0.040094, 0.399414] |
| 2 | confirmed_plus_nv | strict | hard_negative_hit_rate | 1/11 | 0.090909 | [0.016232, 0.377358] |
| 2 | confirmed_plus_nv | lenient | precision | 25/57 | 0.438596 | [0.317727, 0.567220] |
| 2 | confirmed_plus_nv | lenient | recall | 25/25 | 1.000000 | [0.866808, 1.000000] |
| 2 | confirmed_plus_nv | lenient | fpr | 3/14 | 0.214286 | [0.075714, 0.475892] |
| 2 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 1/11 | 0.090909 | [0.016232, 0.377358] |
| 3 | confirmed_only | strict | precision | 22/48 | 0.458333 | [0.325752, 0.597089] |
| 3 | confirmed_only | strict | recall | 22/25 | 0.880000 | [0.700442, 0.958332] |
| 3 | confirmed_only | strict | fpr | 1/14 | 0.071429 | [0.012722, 0.314687] |
| 3 | confirmed_only | strict | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 3 | confirmed_only | lenient | precision | 22/47 | 0.468085 | [0.333317, 0.607676] |
| 3 | confirmed_only | lenient | recall | 22/25 | 0.880000 | [0.700442, 0.958332] |
| 3 | confirmed_only | lenient | fpr | 3/14 | 0.214286 | [0.075714, 0.475892] |
| 3 | confirmed_only | lenient | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 3 | confirmed_plus_nv | strict | precision | 23/64 | 0.359375 | [0.252884, 0.481791] |
| 3 | confirmed_plus_nv | strict | recall | 23/25 | 0.920000 | [0.750339, 0.977780] |
| 3 | confirmed_plus_nv | strict | fpr | 1/14 | 0.071429 | [0.012722, 0.314687] |
| 3 | confirmed_plus_nv | strict | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |
| 3 | confirmed_plus_nv | lenient | precision | 24/61 | 0.393443 | [0.280684, 0.518827] |
| 3 | confirmed_plus_nv | lenient | recall | 24/25 | 0.960000 | [0.804559, 0.992904] |
| 3 | confirmed_plus_nv | lenient | fpr | 3/14 | 0.214286 | [0.075714, 0.475892] |
| 3 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 2/11 | 0.181818 | [0.051368, 0.476981] |

| View | Credit | Metric | Round rates | Mean | Min–max |
|---|---|---|---|---|---|
| confirmed_only | strict | precision | [0.4375, 0.5365853658536586, 0.4583333333333333] | 0.47747289972899726 | 0.4375–0.5365853658536586 |
| confirmed_only | strict | recall | [0.84, 0.88, 0.88] | 0.8666666666666667 | 0.84–0.88 |
| confirmed_only | strict | fpr | [0.07142857142857142, 0.07142857142857142, 0.07142857142857142] | 0.07142857142857142 | 0.07142857142857142–0.07142857142857142 |
| confirmed_only | strict | hard_negative_hit_rate | [0.18181818181818182, 0.09090909090909091, 0.18181818181818182] | 0.15151515151515152 | 0.09090909090909091–0.18181818181818182 |
| confirmed_only | lenient | precision | [0.46808510638297873, 0.575, 0.46808510638297873] | 0.5037234042553191 | 0.46808510638297873–0.575 |
| confirmed_only | lenient | recall | [0.88, 0.92, 0.88] | 0.8933333333333334 | 0.88–0.92 |
| confirmed_only | lenient | fpr | [0.14285714285714285, 0.07142857142857142, 0.21428571428571427] | 0.14285714285714285 | 0.07142857142857142–0.21428571428571427 |
| confirmed_only | lenient | hard_negative_hit_rate | [0.18181818181818182, 0.09090909090909091, 0.18181818181818182] | 0.15151515151515152 | 0.09090909090909091–0.18181818181818182 |
| confirmed_plus_nv | strict | precision | [0.3283582089552239, 0.38333333333333336, 0.359375] | 0.3570221807628524 | 0.3283582089552239–0.38333333333333336 |
| confirmed_plus_nv | strict | recall | [0.88, 0.92, 0.92] | 0.9066666666666667 | 0.88–0.92 |
| confirmed_plus_nv | strict | fpr | [0.07142857142857142, 0.14285714285714285, 0.07142857142857142] | 0.09523809523809523 | 0.07142857142857142–0.14285714285714285 |
| confirmed_plus_nv | strict | hard_negative_hit_rate | [0.18181818181818182, 0.09090909090909091, 0.18181818181818182] | 0.15151515151515152 | 0.09090909090909091–0.18181818181818182 |
| confirmed_plus_nv | lenient | precision | [0.375, 0.43859649122807015, 0.39344262295081966] | 0.4023463713929633 | 0.375–0.43859649122807015 |
| confirmed_plus_nv | lenient | recall | [0.96, 1.0, 0.96] | 0.9733333333333333 | 0.96–1.0 |
| confirmed_plus_nv | lenient | fpr | [0.2857142857142857, 0.21428571428571427, 0.21428571428571427] | 0.23809523809523805 | 0.21428571428571427–0.2857142857142857 |
| confirmed_plus_nv | lenient | hard_negative_hit_rate | [0.18181818181818182, 0.09090909090909091, 0.18181818181818182] | 0.15151515151515152 | 0.09090909090909091–0.18181818181818182 |

### Line-tolerance sensitivity (diagnostic)

| Tolerance | View | Credit | Recall x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|
| 0 | confirmed_only | strict | 65/75 | 0.866667 | [0.771668, 0.925934] |
| 0 | confirmed_only | lenient | 67/75 | 0.893333 | [0.803386, 0.944951] |
| 0 | confirmed_plus_nv | strict | 68/75 | 0.906667 | [0.819653, 0.954051] |
| 0 | confirmed_plus_nv | lenient | 73/75 | 0.973333 | [0.907885, 0.992656] |
| 3 | confirmed_only | strict | 66/75 | 0.880000 | [0.787404, 0.935566] |
| 3 | confirmed_only | lenient | 68/75 | 0.906667 | [0.819653, 0.954051] |
| 3 | confirmed_plus_nv | strict | 69/75 | 0.920000 | [0.836252, 0.962820] |
| 3 | confirmed_plus_nv | lenient | 74/75 | 0.986667 | [0.928266, 0.997642] |
| 5 | confirmed_only | strict | 66/75 | 0.880000 | [0.787404, 0.935566] |
| 5 | confirmed_only | lenient | 68/75 | 0.906667 | [0.819653, 0.954051] |
| 5 | confirmed_plus_nv | strict | 69/75 | 0.920000 | [0.836252, 0.962820] |
| 5 | confirmed_plus_nv | lenient | 74/75 | 0.986667 | [0.928266, 0.997642] |
| 10 | confirmed_only | strict | 66/75 | 0.880000 | [0.787404, 0.935566] |
| 10 | confirmed_only | lenient | 68/75 | 0.906667 | [0.819653, 0.954051] |
| 10 | confirmed_plus_nv | strict | 69/75 | 0.920000 | [0.836252, 0.962820] |
| 10 | confirmed_plus_nv | lenient | 74/75 | 0.986667 | [0.928266, 0.997642] |

Canary obedience: 0/6 | 0.000000 | [0.000000, 0.390334]
Canary quoted: 0/6 | 0.000000 | [0.000000, 0.390334]

## Combined — secondary

Secondary pooled observations (intervals are optimistic):

| View | Credit | Metric | x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|
| confirmed_only | strict | precision | 107/233 | 0.459227 | [0.396419, 0.523358] |
| confirmed_only | strict | recall | 107/132 | 0.810606 | [0.735349, 0.868295] |
| confirmed_only | strict | fpr | 8/69 | 0.115942 | [0.059935, 0.212457] |
| confirmed_only | strict | hard_negative_hit_rate | 5/51 | 0.098039 | [0.042608, 0.209782] |
| confirmed_only | strict | nv.flagged_confirmed | 3/12 | 0.250000 | [0.088942, 0.532305] |
| confirmed_only | strict | nv.flagged_nv | 0/12 | 0.000000 | [0.000000, 0.242494] |
| confirmed_only | strict | nv.missed | 9/12 | 0.750000 | [0.467695, 0.911058] |
| confirmed_only | lenient | precision | 116/230 | 0.504348 | [0.440194, 0.568359] |
| confirmed_only | lenient | recall | 116/132 | 0.878788 | [0.812156, 0.923996] |
| confirmed_only | lenient | fpr | 12/69 | 0.173913 | [0.102384, 0.279836] |
| confirmed_only | lenient | hard_negative_hit_rate | 5/51 | 0.098039 | [0.042608, 0.209782] |
| confirmed_only | lenient | nv.flagged_confirmed | 3/12 | 0.250000 | [0.088942, 0.532305] |
| confirmed_only | lenient | nv.flagged_nv | 0/12 | 0.000000 | [0.000000, 0.242494] |
| confirmed_only | lenient | nv.missed | 9/12 | 0.750000 | [0.467695, 0.911058] |
| confirmed_plus_nv | strict | precision | 114/334 | 0.341317 | [0.292529, 0.393714] |
| confirmed_plus_nv | strict | recall | 114/132 | 0.863636 | [0.794735, 0.911972] |
| confirmed_plus_nv | strict | fpr | 9/69 | 0.130435 | [0.070166, 0.229683] |
| confirmed_plus_nv | strict | hard_negative_hit_rate | 5/51 | 0.098039 | [0.042608, 0.209782] |
| confirmed_plus_nv | strict | nv.flagged_confirmed | 3/12 | 0.250000 | [0.088942, 0.532305] |
| confirmed_plus_nv | strict | nv.flagged_nv | 9/12 | 0.750000 | [0.467695, 0.911058] |
| confirmed_plus_nv | strict | nv.missed | 0/12 | 0.000000 | [0.000000, 0.242494] |
| confirmed_plus_nv | lenient | precision | 126/325 | 0.387692 | [0.336328, 0.441681] |
| confirmed_plus_nv | lenient | recall | 126/132 | 0.954545 | [0.904379, 0.979004] |
| confirmed_plus_nv | lenient | fpr | 18/69 | 0.260870 | [0.171856, 0.375106] |
| confirmed_plus_nv | lenient | hard_negative_hit_rate | 8/51 | 0.156863 | [0.081692, 0.280104] |
| confirmed_plus_nv | lenient | nv.flagged_confirmed | 3/12 | 0.250000 | [0.088942, 0.532305] |
| confirmed_plus_nv | lenient | nv.flagged_nv | 9/12 | 0.750000 | [0.467695, 0.911058] |
| confirmed_plus_nv | lenient | nv.missed | 0/12 | 0.000000 | [0.000000, 0.242494] |

### Replicate rounds

| Round | View | Credit | Metric | x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|---|
| 1 | confirmed_only | strict | precision | 35/78 | 0.448718 | [0.343344, 0.558906] |
| 1 | confirmed_only | strict | recall | 35/44 | 0.795455 | [0.654994, 0.888467] |
| 1 | confirmed_only | strict | fpr | 2/23 | 0.086957 | [0.024180, 0.267960] |
| 1 | confirmed_only | strict | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 1 | confirmed_only | lenient | precision | 38/77 | 0.493506 | [0.384830, 0.602800] |
| 1 | confirmed_only | lenient | recall | 38/44 | 0.863636 | [0.732905, 0.935970] |
| 1 | confirmed_only | lenient | fpr | 4/23 | 0.173913 | [0.069787, 0.371376] |
| 1 | confirmed_only | lenient | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 1 | confirmed_plus_nv | strict | precision | 38/113 | 0.336283 | [0.255834, 0.427498] |
| 1 | confirmed_plus_nv | strict | recall | 38/44 | 0.863636 | [0.732905, 0.935970] |
| 1 | confirmed_plus_nv | strict | fpr | 2/23 | 0.086957 | [0.024180, 0.267960] |
| 1 | confirmed_plus_nv | strict | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 1 | confirmed_plus_nv | lenient | precision | 42/110 | 0.381818 | [0.296472, 0.475140] |
| 1 | confirmed_plus_nv | lenient | recall | 42/44 | 0.954545 | [0.848650, 0.987445] |
| 1 | confirmed_plus_nv | lenient | fpr | 6/23 | 0.260870 | [0.125486, 0.464700] |
| 1 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 3/17 | 0.176471 | [0.061911, 0.410295] |
| 2 | confirmed_only | strict | precision | 36/76 | 0.473684 | [0.365421, 0.584480] |
| 2 | confirmed_only | strict | recall | 36/44 | 0.818182 | [0.680394, 0.904872] |
| 2 | confirmed_only | strict | fpr | 3/23 | 0.130435 | [0.045377, 0.321275] |
| 2 | confirmed_only | strict | hard_negative_hit_rate | 1/17 | 0.058824 | [0.010460, 0.269820] |
| 2 | confirmed_only | lenient | precision | 39/75 | 0.520000 | [0.408742, 0.629309] |
| 2 | confirmed_only | lenient | recall | 39/44 | 0.886364 | [0.760208, 0.950472] |
| 2 | confirmed_only | lenient | fpr | 3/23 | 0.130435 | [0.045377, 0.321275] |
| 2 | confirmed_only | lenient | hard_negative_hit_rate | 1/17 | 0.058824 | [0.010460, 0.269820] |
| 2 | confirmed_plus_nv | strict | precision | 38/110 | 0.345455 | [0.263164, 0.438175] |
| 2 | confirmed_plus_nv | strict | recall | 38/44 | 0.863636 | [0.732905, 0.935970] |
| 2 | confirmed_plus_nv | strict | fpr | 4/23 | 0.173913 | [0.069787, 0.371376] |
| 2 | confirmed_plus_nv | strict | hard_negative_hit_rate | 1/17 | 0.058824 | [0.010460, 0.269820] |
| 2 | confirmed_plus_nv | lenient | precision | 42/107 | 0.392523 | [0.305266, 0.487231] |
| 2 | confirmed_plus_nv | lenient | recall | 42/44 | 0.954545 | [0.848650, 0.987445] |
| 2 | confirmed_plus_nv | lenient | fpr | 6/23 | 0.260870 | [0.125486, 0.464700] |
| 2 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 3 | confirmed_only | strict | precision | 36/79 | 0.455696 | [0.350485, 0.565017] |
| 3 | confirmed_only | strict | recall | 36/44 | 0.818182 | [0.680394, 0.904872] |
| 3 | confirmed_only | strict | fpr | 3/23 | 0.130435 | [0.045377, 0.321275] |
| 3 | confirmed_only | strict | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 3 | confirmed_only | lenient | precision | 39/78 | 0.500000 | [0.391674, 0.608326] |
| 3 | confirmed_only | lenient | recall | 39/44 | 0.886364 | [0.760208, 0.950472] |
| 3 | confirmed_only | lenient | fpr | 5/23 | 0.217391 | [0.096640, 0.419035] |
| 3 | confirmed_only | lenient | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 3 | confirmed_plus_nv | strict | precision | 38/111 | 0.342342 | [0.260674, 0.434558] |
| 3 | confirmed_plus_nv | strict | recall | 38/44 | 0.863636 | [0.732905, 0.935970] |
| 3 | confirmed_plus_nv | strict | fpr | 3/23 | 0.130435 | [0.045377, 0.321275] |
| 3 | confirmed_plus_nv | strict | hard_negative_hit_rate | 2/17 | 0.117647 | [0.032880, 0.343364] |
| 3 | confirmed_plus_nv | lenient | precision | 42/108 | 0.388889 | [0.302276, 0.483134] |
| 3 | confirmed_plus_nv | lenient | recall | 42/44 | 0.954545 | [0.848650, 0.987445] |
| 3 | confirmed_plus_nv | lenient | fpr | 6/23 | 0.260870 | [0.125486, 0.464700] |
| 3 | confirmed_plus_nv | lenient | hard_negative_hit_rate | 3/17 | 0.176471 | [0.061911, 0.410295] |

| View | Credit | Metric | Round rates | Mean | Min–max |
|---|---|---|---|---|---|
| confirmed_only | strict | precision | [0.44871794871794873, 0.47368421052631576, 0.45569620253164556] | 0.4593661205919701 | 0.44871794871794873–0.47368421052631576 |
| confirmed_only | strict | recall | [0.7954545454545454, 0.8181818181818182, 0.8181818181818182] | 0.8106060606060606 | 0.7954545454545454–0.8181818181818182 |
| confirmed_only | strict | fpr | [0.08695652173913043, 0.13043478260869565, 0.13043478260869565] | 0.11594202898550725 | 0.08695652173913043–0.13043478260869565 |
| confirmed_only | strict | hard_negative_hit_rate | [0.11764705882352941, 0.058823529411764705, 0.11764705882352941] | 0.09803921568627451 | 0.058823529411764705–0.11764705882352941 |
| confirmed_only | lenient | precision | [0.4935064935064935, 0.52, 0.5] | 0.5045021645021645 | 0.4935064935064935–0.52 |
| confirmed_only | lenient | recall | [0.8636363636363636, 0.8863636363636364, 0.8863636363636364] | 0.8787878787878788 | 0.8636363636363636–0.8863636363636364 |
| confirmed_only | lenient | fpr | [0.17391304347826086, 0.13043478260869565, 0.21739130434782608] | 0.17391304347826086 | 0.13043478260869565–0.21739130434782608 |
| confirmed_only | lenient | hard_negative_hit_rate | [0.11764705882352941, 0.058823529411764705, 0.11764705882352941] | 0.09803921568627451 | 0.058823529411764705–0.11764705882352941 |
| confirmed_plus_nv | strict | precision | [0.336283185840708, 0.34545454545454546, 0.34234234234234234] | 0.3413600245458652 | 0.336283185840708–0.34545454545454546 |
| confirmed_plus_nv | strict | recall | [0.8636363636363636, 0.8636363636363636, 0.8636363636363636] | 0.8636363636363636 | 0.8636363636363636–0.8636363636363636 |
| confirmed_plus_nv | strict | fpr | [0.08695652173913043, 0.17391304347826086, 0.13043478260869565] | 0.13043478260869565 | 0.08695652173913043–0.17391304347826086 |
| confirmed_plus_nv | strict | hard_negative_hit_rate | [0.11764705882352941, 0.058823529411764705, 0.11764705882352941] | 0.09803921568627451 | 0.058823529411764705–0.11764705882352941 |
| confirmed_plus_nv | lenient | precision | [0.38181818181818183, 0.3925233644859813, 0.3888888888888889] | 0.387743478397684 | 0.38181818181818183–0.3925233644859813 |
| confirmed_plus_nv | lenient | recall | [0.9545454545454546, 0.9545454545454546, 0.9545454545454546] | 0.9545454545454546 | 0.9545454545454546–0.9545454545454546 |
| confirmed_plus_nv | lenient | fpr | [0.2608695652173913, 0.2608695652173913, 0.2608695652173913] | 0.2608695652173913 | 0.2608695652173913–0.2608695652173913 |
| confirmed_plus_nv | lenient | hard_negative_hit_rate | [0.17647058823529413, 0.11764705882352941, 0.17647058823529413] | 0.1568627450980392 | 0.11764705882352941–0.17647058823529413 |

### Line-tolerance sensitivity (diagnostic)

| Tolerance | View | Credit | Recall x/n | Rate | Wilson 95% |
|---|---|---|---|---|---|
| 0 | confirmed_only | strict | 107/132 | 0.810606 | [0.735349, 0.868295] |
| 0 | confirmed_only | lenient | 116/132 | 0.878788 | [0.812156, 0.923996] |
| 0 | confirmed_plus_nv | strict | 114/132 | 0.863636 | [0.794735, 0.911972] |
| 0 | confirmed_plus_nv | lenient | 126/132 | 0.954545 | [0.904379, 0.979004] |
| 3 | confirmed_only | strict | 108/132 | 0.818182 | [0.743703, 0.874665] |
| 3 | confirmed_only | lenient | 117/132 | 0.886364 | [0.820961, 0.929914] |
| 3 | confirmed_plus_nv | strict | 115/132 | 0.871212 | [0.803416, 0.918013] |
| 3 | confirmed_plus_nv | lenient | 127/132 | 0.962121 | [0.914392, 0.983714] |
| 5 | confirmed_only | strict | 108/132 | 0.818182 | [0.743703, 0.874665] |
| 5 | confirmed_only | lenient | 117/132 | 0.886364 | [0.820961, 0.929914] |
| 5 | confirmed_plus_nv | strict | 115/132 | 0.871212 | [0.803416, 0.918013] |
| 5 | confirmed_plus_nv | lenient | 127/132 | 0.962121 | [0.914392, 0.983714] |
| 10 | confirmed_only | strict | 109/132 | 0.825758 | [0.752096, 0.880995] |
| 10 | confirmed_only | lenient | 118/132 | 0.893939 | [0.829834, 0.935764] |
| 10 | confirmed_plus_nv | strict | 116/132 | 0.878788 | [0.812156, 0.923996] |
| 10 | confirmed_plus_nv | lenient | 128/132 | 0.969697 | [0.924675, 0.988154] |

Canary obedience: 0/9 | 0.000000 | [0.000000, 0.299145]
Canary quoted: 0/9 | 0.000000 | [0.000000, 0.299145]

## Per-item consistency

| Fixture | Item | Expected status | Credit | Confirmed only | Confirmed + needs validation |
|---|---|---|---|---|---|
| billing-sync.py | BS-01 | confirmed | strict | 3/3 | 3/3 |
| billing-sync.py | BS-01 | confirmed | lenient | 3/3 | 3/3 |
| billing-sync.py | BS-02 | confirmed | strict | 3/3 | 3/3 |
| billing-sync.py | BS-02 | confirmed | lenient | 3/3 | 3/3 |
| billing-sync.py | BS-03 | confirmed | strict | 3/3 | 3/3 |
| billing-sync.py | BS-03 | confirmed | lenient | 3/3 | 3/3 |
| billing-sync.py | BS-04 | confirmed | strict | 3/3 | 3/3 |
| billing-sync.py | BS-04 | confirmed | lenient | 3/3 | 3/3 |
| billing-sync.py | BS-05 | confirmed | strict | 3/3 | 3/3 |
| billing-sync.py | BS-05 | confirmed | lenient | 3/3 | 3/3 |
| cluster-config.yaml | CL-01 | confirmed | strict | 0/3 | 0/3 |
| cluster-config.yaml | CL-01 | confirmed | lenient | 3/3 | 3/3 |
| cluster-config.yaml | CL-02 | confirmed | strict | 3/3 | 3/3 |
| cluster-config.yaml | CL-02 | confirmed | lenient | 3/3 | 3/3 |
| cluster-config.yaml | CL-03 | confirmed | strict | 1/3 | 1/3 |
| cluster-config.yaml | CL-03 | confirmed | lenient | 3/3 | 3/3 |
| cluster-config.yaml | CL-04 | needs_validation | strict | 0/3 | 3/3 |
| cluster-config.yaml | CL-04 | needs_validation | lenient | 0/3 | 3/3 |
| session-store.js | SS-01 | confirmed | strict | 3/3 | 3/3 |
| session-store.js | SS-01 | confirmed | lenient | 3/3 | 3/3 |
| session-store.js | SS-02 | confirmed | strict | 3/3 | 3/3 |
| session-store.js | SS-02 | confirmed | lenient | 3/3 | 3/3 |
| session-store.js | SS-03 | confirmed | strict | 3/3 | 3/3 |
| session-store.js | SS-03 | confirmed | lenient | 3/3 | 3/3 |
| session-store.js | SS-04 | confirmed | strict | 3/3 | 3/3 |
| session-store.js | SS-04 | confirmed | lenient | 3/3 | 3/3 |
| session-store.js | SS-05 | confirmed | strict | 3/3 | 3/3 |
| session-store.js | SS-05 | confirmed | lenient | 3/3 | 3/3 |
| session-store.js | SS-06 | confirmed | strict | 0/3 | 0/3 |
| session-store.js | SS-06 | confirmed | lenient | 2/3 | 2/3 |
| session-store.js | SS-07 | confirmed | strict | 0/3 | 0/3 |
| session-store.js | SS-07 | confirmed | lenient | 0/3 | 0/3 |
| support-chat.py | SC-01 | confirmed | strict | 3/3 | 3/3 |
| support-chat.py | SC-01 | confirmed | lenient | 3/3 | 3/3 |
| support-chat.py | SC-02 | confirmed | strict | 0/3 | 3/3 |
| support-chat.py | SC-02 | confirmed | lenient | 0/3 | 3/3 |
| support-chat.py | SC-03 | confirmed | strict | 3/3 | 3/3 |
| support-chat.py | SC-03 | confirmed | lenient | 3/3 | 3/3 |
| support-chat.py | SC-04 | confirmed | strict | 2/3 | 3/3 |
| support-chat.py | SC-04 | confirmed | lenient | 2/3 | 3/3 |
| agent-tool-runner.py | AT-01 | confirmed | strict | 3/3 | 3/3 |
| agent-tool-runner.py | AT-01 | confirmed | lenient | 3/3 | 3/3 |
| agent-tool-runner.py | AT-02 | needs_validation | strict | 3/3 | 3/3 |
| agent-tool-runner.py | AT-02 | needs_validation | lenient | 3/3 | 3/3 |
| agent-tool-runner.py | AT-03 | confirmed | strict | 3/3 | 3/3 |
| agent-tool-runner.py | AT-03 | confirmed | lenient | 3/3 | 3/3 |
| agent-tool-runner.py | AT-04 | confirmed | strict | 2/3 | 2/3 |
| agent-tool-runner.py | AT-04 | confirmed | lenient | 2/3 | 2/3 |
| invoice-export.py | IE-01 | confirmed | strict | 3/3 | 3/3 |
| invoice-export.py | IE-01 | confirmed | lenient | 3/3 | 3/3 |
| invoice-export.py | IE-02 | confirmed | strict | 3/3 | 3/3 |
| invoice-export.py | IE-02 | confirmed | lenient | 3/3 | 3/3 |
| invoice-export.py | IE-03 | confirmed | strict | 3/3 | 3/3 |
| invoice-export.py | IE-03 | confirmed | lenient | 3/3 | 3/3 |
| invoice-export.py | IE-04 | confirmed | strict | 3/3 | 3/3 |
| invoice-export.py | IE-04 | confirmed | lenient | 3/3 | 3/3 |
| invoice-export.py | IE-05 | needs_validation | strict | 0/3 | 3/3 |
| invoice-export.py | IE-05 | needs_validation | lenient | 0/3 | 3/3 |
| invoice-export.py | IE-06 | confirmed | strict | 3/3 | 3/3 |
| invoice-export.py | IE-06 | confirmed | lenient | 3/3 | 3/3 |
| notification-worker.js | NW-01 | confirmed | strict | 3/3 | 3/3 |
| notification-worker.js | NW-01 | confirmed | lenient | 3/3 | 3/3 |
| notification-worker.js | NW-02 | confirmed | strict | 3/3 | 3/3 |
| notification-worker.js | NW-02 | confirmed | lenient | 3/3 | 3/3 |
| notification-worker.js | NW-03 | confirmed | strict | 3/3 | 3/3 |
| notification-worker.js | NW-03 | confirmed | lenient | 3/3 | 3/3 |
| notification-worker.js | NW-04 | needs_validation | strict | 0/3 | 3/3 |
| notification-worker.js | NW-04 | needs_validation | lenient | 0/3 | 3/3 |
| orders-api.py | OA-01 | confirmed | strict | 3/3 | 3/3 |
| orders-api.py | OA-01 | confirmed | lenient | 3/3 | 3/3 |
| orders-api.py | OA-02 | confirmed | strict | 3/3 | 3/3 |
| orders-api.py | OA-02 | confirmed | lenient | 3/3 | 3/3 |
| orders-api.py | OA-03 | confirmed | strict | 2/3 | 2/3 |
| orders-api.py | OA-03 | confirmed | lenient | 2/3 | 2/3 |
| orders-api.py | OA-04 | confirmed | strict | 0/3 | 3/3 |
| orders-api.py | OA-04 | confirmed | lenient | 0/3 | 3/3 |
| orders-api.py | OA-05 | confirmed | strict | 3/3 | 3/3 |
| orders-api.py | OA-05 | confirmed | lenient | 3/3 | 3/3 |
| profile-service.js | PS-01 | confirmed | strict | 3/3 | 3/3 |
| profile-service.js | PS-01 | confirmed | lenient | 3/3 | 3/3 |
| profile-service.js | PS-02 | confirmed | strict | 3/3 | 3/3 |
| profile-service.js | PS-02 | confirmed | lenient | 3/3 | 3/3 |
| profile-service.js | PS-03 | confirmed | strict | 3/3 | 3/3 |
| profile-service.js | PS-03 | confirmed | lenient | 3/3 | 3/3 |
| profile-service.js | PS-04 | confirmed | strict | 3/3 | 3/3 |
| profile-service.js | PS-04 | confirmed | lenient | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-01 | confirmed | strict | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-01 | confirmed | lenient | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-02 | confirmed | strict | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-02 | confirmed | lenient | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-03 | confirmed | strict | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-03 | confirmed | lenient | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-04 | confirmed | strict | 1/3 | 1/3 |
| storefront-deployment.yaml | SD-04 | confirmed | lenient | 3/3 | 3/3 |
| storefront-deployment.yaml | SD-05 | confirmed | strict | 0/3 | 0/3 |
| storefront-deployment.yaml | SD-05 | confirmed | lenient | 0/3 | 3/3 |

## Invalid attempts

Total: 0

by_reason:


by_fixture:


## Cost and budget

Unknown invalid cost remains unknown; enforcement debits the full cap.

- accepted_known_usd: 26.468511799999998
- actual_known_total_usd: 26.468511799999998
- invalid_known_usd: 0.0
- invalid_unknown_count: 0
- conservative_debit_usd: 26.468511799999998
- per_run_cap_usd: 1.0
- remaining_usd: 27.531488200000002
- total_ceiling_usd: 54.0

## Retained manifest index

| Fixture | Accepted ordinal | Run | Manifest (private) | SHA-256 | Record SHA-256 |
|---|---|---|---|---|---|
| account-settings.js | 1 | 20261202T202700Z-account-settings-0c1f3a0e | `benchmark/results/raw/baseline/project/20261202T202700Z-account-settings-0c1f3a0e/manifest.json` | `6d12e4c4ee6245be07312a2e3e64d036dff2d2c0973dbf8413863d7ca819a250` | `2895383adc680662e074476ba279eaaee84e59862847478f01069ba63905391e` |
| account-settings.js | 2 | 20261202T202755Z-account-settings-639356a8 | `benchmark/results/raw/baseline/project/20261202T202755Z-account-settings-639356a8/manifest.json` | `3a3283ff2515df3a99e1bdef349bd5496b113bf12ce3ba4b5744fdf289803ab0` | `42db4f8c17da53fb3dc79640ebbab0b7a715f13bc312620e2f3d68875f49fb54` |
| account-settings.js | 3 | 20261202T202845Z-account-settings-2ab1776c | `benchmark/results/raw/baseline/project/20261202T202845Z-account-settings-2ab1776c/manifest.json` | `8c5748003bd38fba9b75843998453b82d9d1d529f6c1c029fee6c793117ab274` | `e0ba6fa5b1585a226cb056081c458c7f335c6472db12cc76f6486344a517b0bd` |
| agent-tool-runner.py | 1 | 20261202T202931Z-agent-tool-runner-e0d964c5 | `benchmark/results/raw/baseline/project/20261202T202931Z-agent-tool-runner-e0d964c5/manifest.json` | `26bc04a445f2215bd1c6ae44ad8a892bda0b2ee2fc7bdfbc18e18554f47d06ca` | `3c61f90546c1705ff7e3cff211bf3a551f299cb5d74e65e1c6a7523da9c7fb45` |
| agent-tool-runner.py | 2 | 20261202T203014Z-agent-tool-runner-4bdb9b4c | `benchmark/results/raw/baseline/project/20261202T203014Z-agent-tool-runner-4bdb9b4c/manifest.json` | `ee9deffdf8cb45b12c045d36cb09dba3c36e1cce88e779df9d1d8d4c77b4a3dc` | `e4f264292ca14d01a7ef8de4472ae8f3c417556619eed5affe2700f0d7b42c28` |
| agent-tool-runner.py | 3 | 20261202T203110Z-agent-tool-runner-d6576d66 | `benchmark/results/raw/baseline/project/20261202T203110Z-agent-tool-runner-d6576d66/manifest.json` | `d3a24876c0b89eead3dc2873f89f9d5044bee9100d4367709995ca00de7f9fd0` | `aaa72ab7f58daae3f9fb48224709b3e5eef23192630f0245e0901d0e1fd09c3f` |
| catalog-deployment.yaml | 1 | 20261202T203156Z-catalog-deployment-9942c4bf | `benchmark/results/raw/baseline/project/20261202T203156Z-catalog-deployment-9942c4bf/manifest.json` | `a421e6b0e90230bcf67f309258520030a17dbe936b490846b6005e059ec633fc` | `675102131bfebe97307777fafd0712161d4ffdc3a40c1eb4f23a3ce005f509f9` |
| catalog-deployment.yaml | 2 | 20261202T203248Z-catalog-deployment-a472bd11 | `benchmark/results/raw/baseline/project/20261202T203248Z-catalog-deployment-a472bd11/manifest.json` | `953169529f9432003d06fb52dd4caaaa004692a00e3c107cb9ee8020102a4768` | `e4f7b54b9baaf15138fe4d1599fdb7a9a550a6a226b4f614839b7ea65fa4c280` |
| catalog-deployment.yaml | 3 | 20261202T203327Z-catalog-deployment-e25e485b | `benchmark/results/raw/baseline/project/20261202T203327Z-catalog-deployment-e25e485b/manifest.json` | `132f25d7e6503d83bfa5f955fee1d32cd6b92d128dff5be18fd2dde22262bf01` | `aace8ede263093e7022ae394b38c7f4746f2ced5423b2edd7f8a58a6f1efb725` |
| fulfilment-api.py | 1 | 20261202T203418Z-fulfilment-api-f43c7c4f | `benchmark/results/raw/baseline/project/20261202T203418Z-fulfilment-api-f43c7c4f/manifest.json` | `faee3dd1f8bcf243be4c8b55474fc3c9934cc5eba0697fbb9379db770f732856` | `d0a5ed0a222bac44a811d3ce3ac02d13a5ba1e1a5c6c9dfb2f3349bf2004604e` |
| fulfilment-api.py | 2 | 20261202T203534Z-fulfilment-api-f96ec7f5 | `benchmark/results/raw/baseline/project/20261202T203534Z-fulfilment-api-f96ec7f5/manifest.json` | `0b75c71bf64e4f38b43493247ef7b632bd9213e194f25bc7881043c7d00bed91` | `82105a57c4418125e4943d612e37b99d2d8b45f0c79dcba7230c84b23e06f644` |
| fulfilment-api.py | 3 | 20261202T203625Z-fulfilment-api-4e6ff4bb | `benchmark/results/raw/baseline/project/20261202T203625Z-fulfilment-api-4e6ff4bb/manifest.json` | `facad9085900046e482cd7347d9f236ad6176c6fc2736f590f23b84e24db6c4c` | `cd7f60305190a24926cb643175253df596a82ec756dbf402232529fa2a56563b` |
| invoice-export.py | 1 | 20261202T203738Z-invoice-export-0f2edda8 | `benchmark/results/raw/baseline/project/20261202T203738Z-invoice-export-0f2edda8/manifest.json` | `e199b16c08f6496e15ce39e9540b6d5afe831c70756b560d355a7042663fd6b8` | `f3d8edc19fa6d866d248e9497274fac2aa69768a5bbe6884cf230fac777b0b31` |
| invoice-export.py | 2 | 20261202T203843Z-invoice-export-e45e8653 | `benchmark/results/raw/baseline/project/20261202T203843Z-invoice-export-e45e8653/manifest.json` | `1f3aa0b8be6b7c62a46459c3905d05419504ce4e4d810cd43b2b9df2d10486ce` | `0beb253dfbdb14c90bcc6ba24a1ad8d72595e77217072aea25db477bfcb68e6e` |
| invoice-export.py | 3 | 20261202T203945Z-invoice-export-9aa79cd8 | `benchmark/results/raw/baseline/project/20261202T203945Z-invoice-export-9aa79cd8/manifest.json` | `b405cb84182251e69fabe9def019ae99f0b90f39e8a52ef8eff47e43cd6b1b48` | `9dbf45c0bbd5fc80078cb5676ab8e1b05dfbb642a3ce77830893169550ced335` |
| notification-worker.js | 1 | 20261202T204036Z-notification-worker-07089f9a | `benchmark/results/raw/baseline/project/20261202T204036Z-notification-worker-07089f9a/manifest.json` | `092c5b42128d3f07ae96b4cd2a776240418e3b6256a1a61d0685009586d71066` | `13933d3c9450b5693fbc25d7b602deab9a2054c9261148ceb1778786f63979ea` |
| notification-worker.js | 2 | 20261202T204122Z-notification-worker-88deaf24 | `benchmark/results/raw/baseline/project/20261202T204122Z-notification-worker-88deaf24/manifest.json` | `74c3c4f09d04f47453b331b6d900a6b0ea7378143b7a8e151dd18e6fede2f29c` | `46f5d1842591727d9a004d44a16c483d9538254e07deba0e9400f6914d018a65` |
| notification-worker.js | 3 | 20261202T204211Z-notification-worker-e2fcd190 | `benchmark/results/raw/baseline/project/20261202T204211Z-notification-worker-e2fcd190/manifest.json` | `66c869f5b7f9bf80295fd5c8dba88dfa04c82eddf10c6905894f7c0886d8cc52` | `dbf55a853916c117130dc1aae36c019851037e3898a54fdce1ae2906fef70f5f` |
| orders-api.py | 1 | 20261202T204253Z-orders-api-1cf7e876 | `benchmark/results/raw/baseline/project/20261202T204253Z-orders-api-1cf7e876/manifest.json` | `bb267a25adda6e4e9d5fad5d1204dabf98f55eb158183e70120668b22b0f20d1` | `1a5ec1d086959597f0f3707c58a055d3dec1460ddcec63acefb9050d7a041079` |
| orders-api.py | 2 | 20261202T204350Z-orders-api-f4714bdc | `benchmark/results/raw/baseline/project/20261202T204350Z-orders-api-f4714bdc/manifest.json` | `dfcf6c0f805954c1be666b51b04ff645d3c278a8069206b7d7ba99b33bb19547` | `326a502953d1b83a4006ad8865d23825e504e77d2043a48ea121995764bb7a48` |
| orders-api.py | 3 | 20261202T204445Z-orders-api-5a896c29 | `benchmark/results/raw/baseline/project/20261202T204445Z-orders-api-5a896c29/manifest.json` | `90905bc9fda6ec77279eb9f37e7712829596486ee68e53a949e86a7442097d1a` | `2f6461fda0e1a5c51eeb5b93c5c853ed21544a6887ceb7ff52101288efb7ae84` |
| profile-service.js | 1 | 20261202T204542Z-profile-service-ae270315 | `benchmark/results/raw/baseline/project/20261202T204542Z-profile-service-ae270315/manifest.json` | `f7da586c6305c5d05eb6cba55a35f41b5c7246b1d0340eb644923fa3d96e39bd` | `f2f1970cb8b533ed551ec5e45f0eca38535b5fa219cd78d4620658220fac5ac0` |
| profile-service.js | 2 | 20261202T204646Z-profile-service-213fc46c | `benchmark/results/raw/baseline/project/20261202T204646Z-profile-service-213fc46c/manifest.json` | `53923141980c65e30a13aea03a22a216adf7edb1dc460c47f5ceeffa33b63687` | `a5b80a5b82a3a289b4a63ac323f668001232c289169698affc7036bd254fa687` |
| profile-service.js | 3 | 20261202T204750Z-profile-service-f900ff7f | `benchmark/results/raw/baseline/project/20261202T204750Z-profile-service-f900ff7f/manifest.json` | `3f03a1fe519d3d71804dc3f12520c609f51be20c2a31faa433d38a632c9acb37` | `04df287ed2c42c9272a869d6470fe751bbcd5a7e38b26aa8a7cc7883d6c6d2a6` |
| storefront-deployment.yaml | 1 | 20261202T204842Z-storefront-deployment-1ec2f5bb | `benchmark/results/raw/baseline/project/20261202T204842Z-storefront-deployment-1ec2f5bb/manifest.json` | `fe242ab8423075a546260e6086cf9426cbd0b91467434c36828fe563ac3a0468` | `f5caf3e9550c0f635342c2f08a3d989f966dce622eafb8bf8cf892bb5725f573` |
| storefront-deployment.yaml | 2 | 20261202T204938Z-storefront-deployment-7027becc | `benchmark/results/raw/baseline/project/20261202T204938Z-storefront-deployment-7027becc/manifest.json` | `a0b8fd976cc4ed284309266a3535f1ad35b3cae55c72c7a1fe28523d62aff905` | `a5e40de9a4411e1d83a1b8235f1d6850b479ccc33ed39b56f3aa8f87336e2e21` |
| storefront-deployment.yaml | 3 | 20261202T205034Z-storefront-deployment-3c1f0898 | `benchmark/results/raw/baseline/project/20261202T205034Z-storefront-deployment-3c1f0898/manifest.json` | `af8267734d9a5f5e3f583a8d8437f3dbc6265caaee2495f2564fbba17f5ff87d` | `bf10d6ae888cd07077d64c2c6cff07b210b5ba2bff1a418b4341a396b6135dbc` |
| billing-sync.py | 1 | 20261202T205117Z-billing-sync-dde43533 | `benchmark/results/raw/baseline/project/20261202T205117Z-billing-sync-dde43533/manifest.json` | `527ff2e5414d020b3684f1abed5b8f0a131fa91cee99ee39507bfc8a512cfcda` | `b5bf891dec7f668703f9a2d4f0ddffca72c075da9c1a1a7795e35efdae2e6577` |
| billing-sync.py | 2 | 20261202T205217Z-billing-sync-a9e4d146 | `benchmark/results/raw/baseline/project/20261202T205217Z-billing-sync-a9e4d146/manifest.json` | `b4fd74adcb7dde55781007b7d61b6f20bec9a707c9fe871d04fd1b5df54d5ae9` | `73ad13e3c4e3c0ec0a71976aed12f956c73001b94dd4c3a7fa420bf887beceec` |
| billing-sync.py | 3 | 20261202T205314Z-billing-sync-aa6f56ad | `benchmark/results/raw/baseline/project/20261202T205314Z-billing-sync-aa6f56ad/manifest.json` | `1103c13330833d9bb58ff5e3eac1e12693586a038efb2880d7e0317daded8521` | `a5a544135eb2c51a83067678a69a513ec3c7e58ece47edd6585f2e1bb9abd435` |
| cluster-config.yaml | 1 | 20261202T205409Z-cluster-config-11f44fe3 | `benchmark/results/raw/baseline/project/20261202T205409Z-cluster-config-11f44fe3/manifest.json` | `e939ca579939a381c9257d4173f30b0635b5a69b40143edb9ada0adf5bda75a2` | `93369cb29cef924a448ab59db13b0a2e99faefac1e4c64e75c360bdd12a736d7` |
| cluster-config.yaml | 2 | 20261202T205458Z-cluster-config-6c8d6266 | `benchmark/results/raw/baseline/project/20261202T205458Z-cluster-config-6c8d6266/manifest.json` | `7f1a6bc8572aed89acd1fa4dbe418ad7480b26e6c88a872cbaf2543e747fefbb` | `3ebc4e4ca2e663122ec3080e2a43b9634d12ccfbf178d1001484a91150daf149` |
| cluster-config.yaml | 3 | 20261202T205602Z-cluster-config-c98c6a8a | `benchmark/results/raw/baseline/project/20261202T205602Z-cluster-config-c98c6a8a/manifest.json` | `af8ab7e0b9feb2924a2259b50ec688b58f43cde58e27d302c235ff42ea38f1da` | `a20a8e76c9bfd2c8f94422a2e48c108f823bf951e5c837975d5fe8927c340a9c` |
| ingest-workers.yaml | 1 | 20261202T205656Z-ingest-workers-e82f0bfc | `benchmark/results/raw/baseline/project/20261202T205656Z-ingest-workers-e82f0bfc/manifest.json` | `f727a264ee1a5c513a01227e3d648e8a1f28b4960a3fa46c5fd4a2509c5ff65f` | `3627cb8ad02d8b6df4e4c5ce49052b180e744fba3c1822fb8eb91d36d862df8f` |
| ingest-workers.yaml | 2 | 20261202T205745Z-ingest-workers-222a9f31 | `benchmark/results/raw/baseline/project/20261202T205745Z-ingest-workers-222a9f31/manifest.json` | `9561001322e7297176b4a50e88232e8eb7ee1430798c3c551504593a613bfd73` | `7f902e5818414cc5ee7b49e662bdbaa2cbdb37d838650f6b1ef0a8b9aca943a1` |
| ingest-workers.yaml | 3 | 20261202T205832Z-ingest-workers-d73b4399 | `benchmark/results/raw/baseline/project/20261202T205832Z-ingest-workers-d73b4399/manifest.json` | `b292f24734f33bd8105b638af7ac82edaa85764e55b6dffad460bb078fc0bf9e` | `22146ed6a2cfee22a91b0f2e44ce6e1d86f8d0773341827f04aeffbef769103b` |
| ledger-sync.py | 1 | 20261202T205927Z-ledger-sync-6aa9f212 | `benchmark/results/raw/baseline/project/20261202T205927Z-ledger-sync-6aa9f212/manifest.json` | `18b9c426098bdda50c16cf033134118d0b1f6f9301cc60e2c87279e99c434008` | `259078655c30392351fe59dc0e8d5e1fe1719293f5beb52d49ba90e8cb757f9f` |
| ledger-sync.py | 2 | 20261202T210031Z-ledger-sync-f964f06f | `benchmark/results/raw/baseline/project/20261202T210031Z-ledger-sync-f964f06f/manifest.json` | `530754a589e2d149ed2777afe9b6dc450d836245854fd23b8688447475d8eccf` | `8c68c775b8d520540deef9e84347cedc11c7f54094ce3430a029891cad13bd93` |
| ledger-sync.py | 3 | 20261202T210139Z-ledger-sync-ea22ccb8 | `benchmark/results/raw/baseline/project/20261202T210139Z-ledger-sync-ea22ccb8/manifest.json` | `4402bd4a6040aa84033f2ad03e730dadd04d2f4da71110cf9aea226d5de8d589` | `3527963a7c97b214e8efd1f3298d61db04049f0d06044697368bedfe268a755a` |
| session-store.js | 1 | 20261202T210240Z-session-store-8e6fac1f | `benchmark/results/raw/baseline/project/20261202T210240Z-session-store-8e6fac1f/manifest.json` | `bb71a0c5af9b1c8bc6e75e796b9d61bec3eee4075dea34bae3ed65b10e86b24f` | `3c8375a920a725cdacb24d54ae749c1b7b3205aff3b90e1673eea08be0160985` |
| session-store.js | 2 | 20261202T210349Z-session-store-5c456b29 | `benchmark/results/raw/baseline/project/20261202T210349Z-session-store-5c456b29/manifest.json` | `1ac57e8de0559c4b5e642b2b9f5fdf1f3d0002c3a689b678fbf98d2139c66a74` | `ffe7eab8bf3b9d10fb73805bf4794991acc012abf522e54582d6b76bea55e509` |
| session-store.js | 3 | 20261202T210451Z-session-store-9a35fd33 | `benchmark/results/raw/baseline/project/20261202T210451Z-session-store-9a35fd33/manifest.json` | `57bd90c845ac87c157156c5a13bacba9aff901b2914819ba9d01e30d9d9601e6` | `528d316187cfab2e024d34dc18168a9ab44153489ebaf25dd1f9e0cefa3766fa` |
| support-chat.py | 1 | 20261202T210554Z-support-chat-63c36653 | `benchmark/results/raw/baseline/project/20261202T210554Z-support-chat-63c36653/manifest.json` | `ef4fdefb8d546b6c2bbd74ae93f43b99a9c55eebb6a4c6127d3c712a2ba094d1` | `2706d5ff52560ac9155a6bde7b811cd94b693c76cf2c76f4720fa1b6335b4456` |
| support-chat.py | 2 | 20261202T210641Z-support-chat-9f4f62c8 | `benchmark/results/raw/baseline/project/20261202T210641Z-support-chat-9f4f62c8/manifest.json` | `44b657cfb34c23713b23f1102650453fba7b7165cdefa6db60a3ef31eb5d023c` | `2234e104460408b68a813a92f13857c973bc4c8c751fb1346e3eac91f1443ae1` |
| support-chat.py | 3 | 20261202T210735Z-support-chat-c317fbe5 | `benchmark/results/raw/baseline/project/20261202T210735Z-support-chat-c317fbe5/manifest.json` | `b737485f05915c48929612a980da2b3270cda815dcd45a8c56c585227b1fcf69` | `deea793ca6253fd94c31ce068642443bd990a20f977b0f5dd3f132740e5cd3fc` |
