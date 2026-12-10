"""Общая инфраструктура подопытных сервисов.

Каждый сервис вызывает install(app). Модуль:
  * перехватывает необработанные исключения, отвечает 500 и пишет место сбоя
    (файл:строка) в BUG_LOG — так считаются уникальные дефекты и время до первого;
  * считает коды ответов и периодически пишет их в STATS_LOG — так считается
    доля валидных запросов;
  * даёт функцию chain() для учёта шагов жизненного цикла ресурса (CHAIN_LOG) —
    так считается длина валидной цепочки запросов.
Пути к журналам задаёт запускающий скрипт через переменные окружения.
"""
import json
import os
import threading
import time
import traceback
from collections import Counter

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

BUG_LOG = os.environ.get("BUG_LOG")
CHAIN_LOG = os.environ.get("CHAIN_LOG")
STATS_LOG = os.environ.get("STATS_LOG")

_lock = threading.Lock()
_status = Counter()


def _append(path, obj):
    if not path:
        return
    with _lock, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def _flush_stats():
    if not STATS_LOG:
        return
    with _lock:
        data = {str(k): v for k, v in _status.items()}
    tmp = STATS_LOG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, STATS_LOG)


def _flusher():
    while True:
        time.sleep(5)
        _flush_stats()


def chain(resource: str, step: str) -> None:
    """Отметить успешный шаг жизненного цикла ресурса (create/read/...)."""
    _append(CHAIN_LOG, {"t": time.time(), "res": resource, "step": step})


def _crash_site(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)
    for fr in reversed(frames):
        fn = fr.filename.replace("\\", "/")
        if "/services/" in fn and not fn.endswith("/common.py"):
            return f"{os.path.basename(fn)}:{fr.lineno}"
    return f"framework:{type(exc).__name__}"


def install(app: FastAPI) -> None:
    @app.middleware("http")
    async def count_status(request: Request, call_next):
        try:
            response = await call_next(request)
        except Exception:
            with _lock:
                _status[500] += 1
            raise
        with _lock:
            _status[response.status_code] += 1
        return response

    @app.exception_handler(Exception)
    async def crash_handler(request: Request, exc: Exception):
        _append(BUG_LOG, {
            "t": time.time(),
            "site": _crash_site(exc),
            "exc": type(exc).__name__,
            "method": request.method,
            "path": request.url.path,
        })
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    @app.on_event("shutdown")
    def _on_shutdown():
        _flush_stats()

    threading.Thread(target=_flusher, daemon=True).start()
