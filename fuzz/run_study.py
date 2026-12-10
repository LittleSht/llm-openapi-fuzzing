"""Проведение эксперимента: сервисы × плечи (baseline / llm) × повторы.

Каждый прогон:
  1) поднимает сервис под coverage.py (замер покрытия строк и ветвей);
  2) запускает Schemathesis (фазы fuzzing + stateful, режим positive) на заданный
     бюджет времени; в плече llm подключается хук с LLM-значениями;
  3) останавливает сервис и собирает метрики в results/<run>/trials/<прогон>/result.json.
Уже выполненные прогоны пропускаются, поэтому после сбоя или перезагрузки
достаточно запустить скрипт снова.

Запуск:  python fuzz/run_study.py            полный эксперимент
         python fuzz/run_study.py --smoke    проверка за ~3 минуты
"""
import argparse
import csv
import json
import os
import queue
import random
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUZZ = os.path.join(ROOT, "fuzz")
with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as _f:
    CFG = json.load(_f)

CHILDREN = set()
_children_lock = threading.Lock()
_print_lock = threading.Lock()


def say(msg):
    with _print_lock:
        print(msg, flush=True)


def _spawn(cmd, **kw):
    p = subprocess.Popen(cmd, **kw)
    with _children_lock:
        CHILDREN.add(p)
    return p


def _forget(p):
    with _children_lock:
        CHILDREN.discard(p)


def wait_ready(port, timeout=40):
    url = f"http://127.0.0.1:{port}/openapi.json"
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def stop(p, sig=signal.SIGINT, wait=30):
    if p.poll() is None:
        try:
            p.send_signal(sig)
            p.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    _forget(p)


def run_trial(service, arm, rep, budget, port, tdir):
    os.makedirs(tdir, exist_ok=True)
    for name in ("bugs.jsonl", "chain.jsonl", "stats.json", ".coverage", "coverage.json"):
        try:
            os.remove(os.path.join(tdir, name))
        except FileNotFoundError:
            pass
    env = {**os.environ, "PYTHONPATH": ROOT,
           "BUG_LOG": os.path.join(tdir, "bugs.jsonl"),
           "CHAIN_LOG": os.path.join(tdir, "chain.jsonl"),
           "STATS_LOG": os.path.join(tdir, "stats.json")}
    env.pop("SCHEMATHESIS_HOOKS", None)
    svc_log = open(os.path.join(tdir, "service.log"), "w", encoding="utf-8")
    svc = _spawn([sys.executable, "-m", "coverage", "run", "--branch",
                  f"--data-file={os.path.join(tdir, '.coverage')}",
                  f"--include=*/services/{service}.py",
                  "-m", "uvicorn", f"services.{service}:app",
                  "--host", "127.0.0.1", "--port", str(port), "--log-level", "critical"],
                 cwd=ROOT, env=env, stdout=svc_log, stderr=subprocess.STDOUT)
    try:
        if not wait_ready(port):
            raise RuntimeError(f"сервис {service} не запустился (см. {tdir}/service.log)")
        seed = 1000 + 17 * rep + CFG["services"].index(service)
        st_env = {**env}
        generator = "none"
        if arm == "llm":
            pool = os.path.join(ROOT, "values", f"{service}.json")
            with open(pool, encoding="utf-8") as f:
                generator = json.load(f).get("generator", "?")
            st_env.update({"SCHEMATHESIS_HOOKS": "llm_hook", "VALUE_POOL": pool, "POOL_SEED": str(seed),
                           "INJECT_P": str(CFG["inject_probability"]),
                           "PYTHONPATH": FUZZ + os.pathsep + ROOT})
        cmd = [shutil.which("schemathesis") or "schemathesis", "run",
               f"http://127.0.0.1:{port}/openapi.json",
               "-m", "positive", "--phases", "fuzzing,stateful", "-c", "not_a_server_error",
               "--max-time", str(budget), "--seed", str(seed), "--generation-database", "none",
               "-w", "1", "--continue-on-failure", "--suppress-health-check", "all",
               "--request-timeout", "10", "--no-color"]
        st_log = open(os.path.join(tdir, "schemathesis.log"), "w", encoding="utf-8")
        t_start = time.time()
        st = _spawn(cmd, cwd=tdir, env=st_env, stdout=st_log, stderr=subprocess.STDOUT)
        try:
            code = st.wait(timeout=budget + 300)
        except subprocess.TimeoutExpired:
            st.kill(); code = st.wait()
        _forget(st)
        t_end = time.time()
        st_log.close()
    finally:
        stop(svc)
        svc_log.close()

    # ---- покрытие
    cov_json = os.path.join(tdir, "coverage.json")
    subprocess.run([sys.executable, "-m", "coverage", "json", f"--data-file={os.path.join(tdir, '.coverage')}",
                    "-o", cov_json], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cov_line = cov_branch = None
    if os.path.exists(cov_json):
        with open(cov_json, encoding="utf-8") as f:
            tot = json.load(f)["totals"]
        cov_line = tot["covered_lines"] / max(tot["num_statements"], 1)
        cov_branch = tot["covered_branches"] / max(tot["num_branches"], 1)

    # ---- дефекты: уникальные места сбоя и время до первого
    first = {}
    for b in read_jsonl(os.path.join(tdir, "bugs.jsonl")):
        if b["t"] >= t_start:
            first[b["site"]] = min(first.get(b["site"], b["t"]), b["t"])
    ttfb = min(first.values()) - t_start if first else float(budget)

    # ---- коды ответов
    counts = {}
    sp = os.path.join(tdir, "stats.json")
    if os.path.exists(sp):
        with open(sp, encoding="utf-8") as f:
            counts = {int(k): v for k, v in json.load(f).items()}
    n_total = sum(counts.values())
    n_rejected = counts.get(400, 0) + counts.get(422, 0)
    n2 = sum(v for k, v in counts.items() if 200 <= k < 300)
    n4 = sum(v for k, v in counts.items() if 400 <= k < 500)
    n5 = sum(v for k, v in counts.items() if k >= 500)

    # ---- длина цепочек: число разных шагов жизненного цикла одного ресурса
    steps = {}
    for c in read_jsonl(os.path.join(tdir, "chain.jsonl")):
        steps.setdefault(c["res"], set()).add(c["step"])
    lengths = [len(s) for s in steps.values()]

    res = {
        "service": service, "arm": arm, "rep": rep, "seed": seed, "budget_s": budget,
        "generator": generator, "schemathesis_exit": code,
        "elapsed_s": round(t_end - t_start, 1),
        "cov_line": cov_line, "cov_branch": cov_branch,
        "bugs_unique": len(first), "bug_sites": ";".join(sorted(first)),
        "bug_first_s": json.dumps({k: round(v - t_start, 2) for k, v in sorted(first.items())}),
        "ttfb_s": round(ttfb, 2), "ttfb_event": int(bool(first)),
        "requests": n_total, "n_2xx": n2, "n_4xx": n4, "n_5xx": n5, "n_rejected_400_422": n_rejected,
        "validity": (n_total - n_rejected) / n_total if n_total else None,
        "resources_created": sum(1 for s in steps.values() if "create" in s),
        "chain_max": max(lengths) if lengths else 0,
        "chain_mean": sum(lengths) / len(lengths) if lengths else 0.0,
    }
    with open(os.path.join(tdir, "result.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    return res


def collect(run_dir):
    rows = []
    tdir = os.path.join(run_dir, "trials")
    for name in sorted(os.listdir(tdir)) if os.path.isdir(tdir) else []:
        p = os.path.join(tdir, name, "result.json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                rows.append(json.load(f))
    if rows:
        with open(os.path.join(run_dir, "results.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader(); w.writerows(rows)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true", help="короткая проверка конвейера")
    ap.add_argument("--allow-fake", action="store_true", help="разрешить значения-заглушки (только для отладки)")
    ap.add_argument("--parallel", type=int, default=CFG["parallel"])
    ap.add_argument("--budget", type=int, help="переопределить бюджет одного прогона, с (отладка)")
    ap.add_argument("--repeats", type=int, help="переопределить число повторов (отладка)")
    ap.add_argument("--out", help="имя папки результатов внутри results/ (отладка)")
    args = ap.parse_args()

    budget = args.budget or (CFG["smoke"]["budget_seconds"] if args.smoke else CFG["budget_seconds"])
    repeats = args.repeats or (CFG["smoke"]["repeats"] if args.smoke else CFG["repeats"])
    run_dir = os.path.join(ROOT, "results", args.out or ("smoke" if args.smoke else "main"))
    os.makedirs(os.path.join(run_dir, "trials"), exist_ok=True)

    # проверка значений LLM
    for svc in CFG["services"]:
        p = os.path.join(ROOT, "values", f"{svc}.json")
        if not os.path.exists(p):
            sys.exit(f"[ОШИБКА] Нет файла values/{svc}.json — сначала запустите генерацию значений (шаг 1).")
        with open(p, encoding="utf-8") as f:
            gen = json.load(f).get("generator", "")
        if gen == "fake" and not (args.smoke or args.allow_fake):
            sys.exit("[ОШИБКА] values/*.json созданы заглушкой (--fake). Для настоящего эксперимента "
                     "перегенерируйте значения через Ollama (шаг 1).")

    trials = [(s, a, r) for s in CFG["services"] for a in CFG["arms"] for r in range(1, repeats + 1)]
    random.Random(2026).shuffle(trials)  # чередование плеч во времени
    todo = [t for t in trials
            if not os.path.exists(os.path.join(run_dir, "trials", f"{t[0]}__{t[1]}__r{t[2]:02d}", "result.json"))]
    est_h = len(todo) * (budget + 20) / max(args.parallel, 1) / 3600
    say(f"Прогонов всего: {len(trials)}, осталось: {len(todo)}, бюджет: {budget} с, параллельно: {args.parallel}.")
    say(f"Ориентировочное время: {est_h:.1f} ч. Результаты: {run_dir}")

    ports = queue.Queue()
    for i in range(args.parallel):
        ports.put(9100 + i)

    def job(t):
        port = ports.get()
        try:
            s, a, r = t
            return run_trial(s, a, r, budget, port,
                             os.path.join(run_dir, "trials", f"{s}__{a}__r{r:02d}"))
        finally:
            ports.put(port)

    def on_signal(signum, frame):
        say("\nОстановка... запущенные прогоны будут прерваны; повторный запуск продолжит с места остановки.")
        with _children_lock:
            for p in list(CHILDREN):
                try:
                    p.kill()
                except Exception:
                    pass
        os._exit(130)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    done, failed, t0 = 0, 0, time.time()
    with ThreadPoolExecutor(max_workers=args.parallel) as ex:
        futs = {ex.submit(job, t): t for t in todo}
        for fut in as_completed(futs):
            s, a, r = futs[fut]
            done += 1
            try:
                res = fut.result()
                cov = f"{res['cov_line'] * 100:.1f}%" if res["cov_line"] is not None else "—"
                val = f"{res['validity'] * 100:.0f}%" if res["validity"] is not None else "—"
                say(f"[{done}/{len(todo)}] {s:9} {a:8} r{r:02d}: покрытие {cov}, дефектов {res['bugs_unique']}, "
                    f"валидность {val}, цепочка {res['chain_max']}, запросов {res['requests']}")
            except Exception as e:
                failed += 1
                say(f"[{done}/{len(todo)}] {s} {a} r{r:02d}: ОШИБКА {e}")
            if done % args.parallel == 0 and done < len(todo):
                left = (time.time() - t0) / done * (len(todo) - done)
                say(f"    … осталось примерно {left / 3600:.1f} ч")

    rows = collect(run_dir)
    say(f"\nГотово: {len(rows)} прогонов в {os.path.join(run_dir, 'results.csv')}; ошибок: {failed}.")
    if args.smoke:
        ok = (failed == 0 and len(rows) == len(trials)
              and all(r["requests"] > 0 and r["cov_line"] for r in rows))
        say("ПРОВЕРКА ПРОЙДЕНА: можно запускать полный эксперимент." if ok
            else "ПРОВЕРКА НЕ ПРОЙДЕНА: пришлите папку results/smoke для диагностики.")


if __name__ == "__main__":
    main()
