# LLM-guided OpenAPI fuzzing: complete request examples from a local LLM vs. schema-only generation

Code, data and analysis for the paper

> D. I. Li, “Fuzzing Web Services from OpenAPI Specifications with Context-Aware Input Generation by a Local Language Model,”
> International Information Technology University (IITU), Almaty, 2026.

A local LLM (llama3.1:8b via Ollama) reads the schemas and field descriptions of an OpenAPI specification and generates
complete, valid request examples in advance. A Schemathesis hook injects them into 80% of the generated test cases.
The baseline is the same Schemathesis configuration without the hook, so **the two variants share one engine and differ
only in the source of input values**. The model never sees the service code and generates only valid values — no attack
payloads.

## Main results (4 services × 2 variants × 10 runs × 15 min, ~7.7 M requests)

| Metric | Baseline | LLM variant |
|---|---|---|
| Unique defects per run | 1.5 | 3.0 (IRR = 2.00, 95% CI [1.47, 2.73]) |
| Requests accepted by the service | 51.7% | 83.2% |
| Median line coverage | 62.7% | 96.0% |
| Median branch coverage | 35.0% | 84.7% |
| Seeded defects found (of 17) | 5 (all shallow) | 11 |
| Median time to first defect | 2.5 s | 2.3 s (log-rank p = 0.377) |

Full results: [`results/main/analysis/summary.md`](results/main/analysis/summary.md) (in Russian) and
[`summary.json`](results/main/analysis/summary.json); raw per-run data: [`results/main/results.csv`](results/main/results.csv).

## Repository layout

```
services/            four FastAPI services under test with 17 seeded defects (marked "# BUG-<id> <CWE> <depth>")
fuzz/
  generate_values.py LLM value generation through Ollama (--fake: heuristic stub for pipeline testing only)
  llm_hook.py        Schemathesis map_case hook that injects the LLM examples
  run_study.py       runs all trials and collects metrics
  run_all.py         statistical analysis, tables and figures (pre-registered plan)
  fig_bug_times.py, paper_figs_en.py   paper figures
values/              LLM-generated examples and the full log of prompts and raw model responses
results/main/        results of the 80 runs reported in the paper and their analysis
config.json          experiment parameters
```

## Reproducing the experiment

Requirements: Docker (Docker Desktop on Windows/macOS), ~15 GB of disk space, 16 GB of RAM or more.

```bash
docker compose build
docker compose up -d ollama
docker compose exec ollama ollama pull llama3.1:8b
docker compose run --rm runner python fuzz/generate_values.py      # LLM examples -> values/ (10-40 min on CPU)
docker compose run --rm runner python fuzz/run_study.py --smoke    # 3-minute pipeline check
docker compose run --rm runner python fuzz/run_study.py            # full experiment (~5-6 h, resumable)
docker compose run --rm runner python fuzz/run_all.py              # statistics, tables, figures
```

On Windows the same steps are available as `0_setup.bat` … `5_pack_results.bat`; a step-by-step guide in Russian is in
[`README.ru.md`](README.ru.md). To re-run only the analysis on the published data, run the last command (or
`python fuzz/run_all.py` with the packages from `requirements.txt`).

Note that regenerating `values/` with the model produces new examples; the examples used in the paper are the ones
stored in this repository (model digest `sha256:46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e`,
temperature 0.7, seed 42).

## Seeded defects

Depth: **shallow** — reachable with almost any schema-conforming data; **medium** — requires semantically valid values;
**deep** — additionally requires preceding requests.

| ID | Service | CWE | Depth | Description |
|---|---|---|---|---|
| B01 | bookstore | CWE-129 | medium | book older than ~100 years: index out of range in the age-label list |
| B02 | bookstore | CWE-369 | shallow | `limit=0`: division by zero when computing the page number |
| B03 | bookstore | CWE-129 | shallow | empty or whitespace query: access to a non-existent first word |
| B04 | bookstore | CWE-369 | deep | discount before restocking: division by zero stock |
| C01 | clinic | CWE-20 | medium | doctor DR-0005 is in the directory but not in the schedule |
| C02 | clinic | CWE-129 | medium | 17:00 passes validation but has no slot index |
| C03 | clinic | CWE-20 | deep | rescheduling a confirmed appointment to the end of a month: invalid reminder date |
| C04 | clinic | CWE-20 | shallow | unknown specialty: 500 instead of 404 |
| P01 | payments | CWE-1284 | deep | very large transfer amount: Decimal precision overflow |
| P02 | payments | CWE-20 | deep | transfer currency without an exchange rate to the account currency |
| P03 | payments | CWE-369 | deep | one-day statement period: division by zero |
| P04 | payments | CWE-672 | deep | statement after the recipient account is closed: access to a deleted resource |
| P05 | payments | CWE-20 | shallow | unsupported currency pair: 500 instead of 404 |
| S01 | shipping | CWE-20 | medium | Canada is accepted but missing from the tariff-zone table |
| S02 | shipping | CWE-129 | medium | express parcel over 30 kg: index out of range in the surcharge table |
| S03 | shipping | CWE-754 | deep | dispatch without a label: access to a missing field |
| S04 | shipping | CWE-369 | shallow | weight 0 is allowed by the schema: division by zero |

## Experimental setup

Schemathesis 4.35.2, `-m positive --phases fuzzing,stateful -c not_a_server_error --generation-database none -w 1`,
900 s per run, the same seed for both variants in each repetition, shuffled run order, 4 runs in parallel, Docker
(Python 3.13), host Windows 11 with 32 GB RAM, December 9–10, 2026. Versions of all Python packages are pinned in
`requirements.txt`.

## License

Code: MIT (see [`LICENSE`](LICENSE)). Data in `results/` and `values/`: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
