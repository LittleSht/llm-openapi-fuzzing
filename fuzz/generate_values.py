"""Генерация корректных значений параметров с помощью локальной LLM (Ollama).

Модель видит только спецификацию OpenAPI (схемы и описания полей), но не код
сервиса. Для каждой операции с телом запроса или query-параметрами она
возвращает несколько полных примеров; примеры проверяются по JSON Schema, а
прошедшие проверку сохраняются в values/<service>.json. Все промпты и сырые
ответы модели пишутся в values/<service>.log.jsonl для воспроизводимости.

Запуск:  python fuzz/generate_values.py            (нужен запущенный Ollama)
         python fuzz/generate_values.py --fake     (заглушка без LLM, только для
                                                    проверки конвейера; результаты
                                                    с ней в статью не идут)
"""
import argparse
import copy
import datetime as dt
import importlib
import json
import os
import random
import sys
import time

import jsonschema
import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as _f:
    CFG = json.load(_f)
VALUES_DIR = os.path.join(ROOT, "values")

PROMPT = """You generate test data for a REST API.
API: {title}. {api_desc}
Operation: {method} {path} - {summary}
Today's date: {today}.

JSON Schema of the {part}. Field descriptions state the business rules that the server enforces:
{schema}

Return a JSON object of the form {{"examples": [ ... ]}} containing {n} different {what}.
Every example must satisfy the schema AND every rule written in the field descriptions.
Use realistic and diverse values. Return JSON only, without comments."""


# ---------------------------------------------------------------- схемы
def resolve(node, components):
    """Раскрыть $ref и вернуть самодостаточную схему."""
    if isinstance(node, dict):
        if "$ref" in node:
            name = node["$ref"].split("/")[-1]
            return resolve(components[name], components)
        return {k: resolve(v, components) for k, v in node.items()}
    if isinstance(node, list):
        return [resolve(v, components) for v in node]
    return node


def operations(spec):
    comps = spec.get("components", {}).get("schemas", {})
    for path, item in spec["paths"].items():
        for method, op in item.items():
            if method not in ("get", "post", "put", "patch", "delete"):
                continue
            parts = []
            body = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
            if body:
                parts.append(("body", resolve(body, comps)))
            qparams = [p for p in op.get("parameters", []) if p.get("in") == "query"]
            if qparams:
                props, req = {}, []
                for p in qparams:
                    s = resolve(p.get("schema", {}), comps)
                    if p.get("description"):
                        s = {**s, "description": p["description"]}
                    props[p["name"]] = s
                    if p.get("required"):
                        req.append(p["name"])
                parts.append(("query", {"type": "object", "properties": props, "required": req}))
            for part, schema in parts:
                yield method.upper(), path, op.get("summary", ""), part, schema


def strip_titles(schema, in_props=False):
    """Убрать служебные заголовки схем (ключ title), не трогая поля с именем title."""
    if isinstance(schema, dict):
        return {k: strip_titles(v, in_props=(k == "properties")) for k, v in schema.items()
                if in_props or not (k == "title" and isinstance(v, str))}
    if isinstance(schema, list):
        return [strip_titles(v) for v in schema]
    return schema


def valid(example, schema):
    try:
        jsonschema.validate(example, schema, format_checker=jsonschema.FormatChecker())
        return True
    except jsonschema.ValidationError:
        return False


# ---------------------------------------------------------------- Ollama
def ollama_ready(url, model):
    try:
        tags = requests.get(f"{url}/api/tags", timeout=10).json()
    except Exception as e:
        sys.exit(f"[ОШИБКА] Ollama недоступен по адресу {url}: {e}\n"
                 f"Запустите: docker compose up -d ollama")
    for m in tags.get("models", []):
        n = m.get("name", "")
        if n == model or n == model + ":latest" or n.split(":")[0] == model:
            return m.get("digest", "?")
    sys.exit(f"[ОШИБКА] Модель {model} не скачана. Выполните:\n"
             f"  docker compose exec ollama ollama pull {model}")


def ask_llm(url, model, prompt, seed):
    r = requests.post(f"{url}/api/generate", timeout=900, json={
        "model": model, "prompt": prompt, "format": "json", "stream": False,
        "options": {"temperature": CFG["llm_temperature"], "seed": seed}})
    r.raise_for_status()
    return r.json()["response"]


# ---------------------------------------------------------------- заглушка
def _isbn13(rng):
    d = [9, 7, 8] + [rng.randint(0, 9) for _ in range(9)]
    s = sum(x * (1 if i % 2 == 0 else 3) for i, x in enumerate(d))
    d.append((10 - s % 10) % 10)
    return "".join(map(str, d))


def _weekday(rng):
    d = dt.date.today() + dt.timedelta(days=rng.randint(2, 80))
    while d.weekday() >= 5:
        d += dt.timedelta(days=1)
    return d.isoformat()


def fake_example(schema, rng):
    """Эвристическая заглушка вместо LLM — ТОЛЬКО для проверки конвейера."""
    out = {}
    pairs = [("US", "10001"), ("DE", "10115"), ("KZ", "050000"), ("GB", "SW1A 1AA"), ("JP", "100-0001")]
    country, postal = rng.choice(pairs)
    for name, s in schema.get("properties", {}).items():
        t, fmt = s.get("type"), s.get("format")
        n = name.lower()
        if "isbn" in n: v = _isbn13(rng)
        elif n in ("currency", "to", "base", "quote"): v = rng.choice(["USD", "EUR", "KZT"])
        elif "email" in n: v = f"user{rng.randint(1, 999)}@example.com"
        elif n == "doctor_id": v = f"DR-000{rng.randint(1, 4)}"
        elif n == "published": v = f"{rng.randint(1990, 2020)}-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"
        elif n == "date_from": v = "2026-01-01"
        elif n == "date_to": v = "2026-03-01"
        elif fmt == "date": v = _weekday(rng)
        elif n == "time": v = rng.choice(["09:30", "10:00", "14:30"])
        elif n == "iban": v = rng.choice(["DE89370400440532013000", "GB82WEST12345698765432"])
        elif n == "country": v = country
        elif n == "postal_code": v = postal
        elif n == "service": v = rng.choice(["standard", "express"])
        elif n == "specialty": v = rng.choice(["cardiology", "neurology"])
        elif n in ("from_account", "to_account"): v = rng.randint(1, 3)
        elif t == "integer":
            lo = s["exclusiveMinimum"] + 1 if "exclusiveMinimum" in s else s.get("minimum", 1)
            lo = max(int(lo), 1)
            hi = max(int(min(s.get("maximum", 50), 50)), lo)
            v = rng.randint(lo, hi)
        elif t == "number":
            hi = min(s.get("maximum", 100), 100)
            v = round(rng.uniform(1, hi), 2)
        else: v = rng.choice(["Sample text", "War and Peace", "Office supplies"])
        out[name] = v
    return out


# ---------------------------------------------------------------- основной цикл
def generate(service, fake, url, model, n, digest=None):
    mod = importlib.import_module(f"services.{service}")
    spec = mod.app.openapi()
    log_path = os.path.join(VALUES_DIR, f"{service}.log.jsonl")
    open(log_path, "w").close()
    pool, stats = {}, []
    rng = random.Random(CFG["llm_seed"])
    for method, path, summary, part, schema in operations(spec):
        clean = strip_titles(schema)
        prompt = PROMPT.format(title=spec["info"]["title"], api_desc=spec["info"].get("description", ""),
                               method=method, path=path, summary=summary, today=dt.date.today().isoformat(),
                               part="request body" if part == "body" else "query parameters",
                               schema=json.dumps(clean, ensure_ascii=False, indent=1),
                               n=n, what="request bodies" if part == "body" else "sets of query parameters")
        got, seen, calls, t0 = [], set(), 0, time.time()
        for attempt in range(4):
            if len(got) >= n:
                break
            calls += 1
            if fake:
                raw = json.dumps({"examples": [fake_example(clean, rng) for _ in range(n)]})
            else:
                try:
                    raw = ask_llm(url, model, prompt, CFG["llm_seed"] + attempt)
                except Exception as e:
                    raw = f"ERROR: {e}"
            try:
                examples = json.loads(raw).get("examples", [])
            except Exception:
                examples = []
            ok = 0
            for ex in examples if isinstance(examples, list) else []:
                key = json.dumps(ex, sort_keys=True, ensure_ascii=False)
                if isinstance(ex, dict) and key not in seen and valid(ex, schema):
                    seen.add(key); got.append(ex); ok += 1
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"operation": f"{method} {path}", "part": part, "attempt": attempt,
                                    "prompt": prompt, "raw_response": raw,
                                    "returned": len(examples) if isinstance(examples, list) else 0,
                                    "valid_new": ok}, ensure_ascii=False) + "\n")
        key = "bodies" if part == "body" else "queries"
        pool.setdefault(f"{method} {path}", {})[key] = got[:n]
        stats.append({"operation": f"{method} {path}", "part": part, "valid": len(got[:n]),
                      "llm_calls": calls, "seconds": round(time.time() - t0, 1)})
        print(f"  {method:6} {path:32} {part:5}: {len(got[:n])}/{n} корректных примеров "
              f"({calls} вызов(а), {time.time() - t0:.0f} с)")
    out = {"service": service, "generator": "fake" if fake else f"ollama:{model}",
           "created": dt.datetime.now().isoformat(timespec="seconds"),
           "model_digest": digest, "temperature": CFG["llm_temperature"], "seed": CFG["llm_seed"],
           "inject_probability": CFG["inject_probability"],
           "operations": pool, "stats": stats}
    with open(os.path.join(VALUES_DIR, f"{service}.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fake", action="store_true", help="заглушка без LLM (только проверка конвейера)")
    ap.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", CFG["model"]))
    ap.add_argument("--url", default=os.environ.get("OLLAMA_URL", CFG["ollama_url"]))
    args = ap.parse_args()
    os.makedirs(VALUES_DIR, exist_ok=True)
    digest = None if args.fake else ollama_ready(args.url, args.model)
    print(f"Генерация значений: {'ЗАГЛУШКА (fake)' if args.fake else args.model}")
    total = []
    for svc in CFG["services"]:
        print(f"[{svc}]")
        total += generate(svc, args.fake, args.url, args.model, CFG["examples_per_operation"], digest)
    empty = [s["operation"] for s in total if s["valid"] == 0]
    print(f"\nГотово. Операций: {len(total)}, без единого корректного примера: {len(empty)}")
    if empty:
        print("  Без примеров:", ", ".join(empty))
        print("  Это допустимо (для них LLM-плечо совпадает с базовым), но стоит упомянуть в статье.")


if __name__ == "__main__":
    main()
