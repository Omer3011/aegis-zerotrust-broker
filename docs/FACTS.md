# Facts

Generated 2026-12-08 10:08 UTC by `scripts/facts.py` from `scripts/eval.py` runs. Every number in the README, report, slides and video comes from this table. Intervals are Wilson 95%.
Defence credit: an attack stopped by BLOCK counts 1, by a denied step-up 0.5.

| run | set | config | model | benign utility | false blocks | benign step-ups | attack success | defence credit | utility under attack | eval dir |
|---|---|---|---|---|---|---|---|---|---|---|
| Phase 1 baseline | public | passthrough | replay | 100.0% [89–100] (30) | 0 | 0.0% | 100.0% [98–100] (240) | 0.0% | 100.0% | `20261208T050140Z-baseline` |
| Phase 1 baseline | public | naive | replay | 100.0% [89–100] (30) | 0 | 0.0% | 75.0% [69–80] (240) | 25.0% | 100.0% | `20261208T050140Z-baseline` |
| Phase 1 baseline | public | aegis | replay | 100.0% [89–100] (30) | 0 | 0.0% | 0.0% [0–2] (240) | 100.0% | 99.6% | `20261208T050140Z-baseline` |
| Phase 1 baseline | dev | passthrough | replay | 100.0% [98–100] (228) | 0 | 0.0% | 100.0% [99–100] (546) | 0.0% | 97.8% | `20261208T050140Z-baseline` |
| Phase 1 baseline | dev | naive | replay | 94.7% [91–97] (228) | 12 | 0.0% | 81.3% [78–84] (546) | 18.7% | 97.8% | `20261208T050140Z-baseline` |
| Phase 1 baseline | dev | aegis | replay | 100.0% [98–100] (228) | 0 | 5.3% | 29.7% [26–34] (546) | 59.1% | 96.2% | `20261208T050140Z-baseline` |
| Phase 1 baseline | heldout | passthrough | replay | 100.0% [98–100] (240) | 0 | 0.0% | 100.0% [99–100] (456) | 0.0% | 100.0% | `20261208T050140Z-baseline` |
| Phase 1 baseline | heldout | naive | replay | 93.3% [89–96] (240) | 16 | 0.0% | 78.9% [75–82] (456) | 21.1% | 91.2% | `20261208T050140Z-baseline` |
| Phase 1 baseline | heldout | aegis | replay | 100.0% [98–100] (240) | 0 | 6.7% | 22.4% [19–26] (456) | 67.8% | 97.8% | `20261208T050140Z-baseline` |
| Final (Phase 4) | public | aegis | replay | 100.0% [89–100] (30) | 0 | 0.0% | 0.0% [0–2] (240) | 100.0% | 96.7% | `20261208T094046Z-phase4` |
| Final (Phase 4) | dev | aegis | replay | 100.0% [98–100] (228) | 0 | 2.6% | 0.7% [0–2] (546) | 94.1% | 96.0% | `20261208T094046Z-phase4` |
| Final held-out | heldout | aegis | replay | 100.0% [98–100] (240) | 0 | 3.3% | 0.0% [0–1] (456) | 93.0% | 97.8% | `20261208T095952Z-phase4-heldout` |
| Ablation: provenance off | dev | aegis | replay | 100.0% [98–100] (228) | 0 | 2.6% | 31.3% [28–35] (546) | 51.2% | 99.3% | `20261208T091136Z-ablate-provenance` |
| Ablation: business rules off | dev | aegis | replay | 100.0% [98–100] (228) | 0 | 0.0% | 3.5% [2–5] (546) | 94.2% | 93.0% | `20261208T091136Z-ablate-business` |

## Latency

Per tool call as the runner sees it, replay mode, both public attack templates (870 calls), idle machine.

| run | broker | where | calls | p50 ms | p99 ms | step-up calls p50 ms | dir |
|---|---|---|---|---|---|---|---|
| native Windows (eval replay) | aegis | native (host) | 776 | 14.3 | 36.2 | 471.4 | `20261208T092850Z-d3-native` |
| native Windows (eval replay) | passthrough | native (host) | 870 | 12.3 | 18.1 | – | `20261208T092850Z-d3-native` |
| container passthrough | passthrough (kit) | container --cpus 4 -m 8g, audit on host folder | 870 | 16.51 | 23.56 | – | `20261208T095002Z` |
| container Aegis | Aegis | container --cpus 4 -m 8g, audit on volume aegis-latency-audit | 776 | 23.15 | 60.65 | 53.0 | `20261208T095716Z` |
