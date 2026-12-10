"""Хук Schemathesis для LLM-плеча эксперимента.

С вероятностью INJECT_P заменяет поля тела запроса и query-параметры на один из
заранее сгенерированных LLM примеров для этой операции (values/<service>.json).
Идентификаторы в пути не трогаются: их подставляет stateful-фаза Schemathesis.
Всё остальное (порядок запросов, проверки, бюджет) совпадает с базовой линией.
"""
import copy
import json
import os
import random

import schemathesis

_POOL = {}
_path = os.environ.get("VALUE_POOL")
if _path and os.path.exists(_path):
    with open(_path, encoding="utf-8") as f:
        _POOL = json.load(f).get("operations", {})
_P = float(os.environ.get("INJECT_P", "0.8"))
_rng = random.Random(int(os.environ.get("POOL_SEED", "0")))


@schemathesis.hook
def map_case(context, case):
    op = getattr(context, "operation", None)
    if op is None:
        return case
    entry = _POOL.get(f"{case.method.upper()} {op.path}")
    if not entry:
        return case
    bodies = entry.get("bodies") or []
    if bodies and isinstance(case.body, dict) and _rng.random() < _P:
        case.body.update(copy.deepcopy(_rng.choice(bodies)))
    queries = entry.get("queries") or []
    if queries and _rng.random() < _P:
        q = dict(case.query or {})
        q.update(copy.deepcopy(_rng.choice(queries)))
        case.query = q
    return case
