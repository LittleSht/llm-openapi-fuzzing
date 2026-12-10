"""Сервис «Доставка»: расчёт тарифов и оформление отправлений. Метки дефектов — как в bookstore.py."""
import re

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from services.common import chain, install

app = FastAPI(title="Shipping API", version="1.0",
              description="Оформление посылок по странам. Вес посылки до 70 кг.")
install(app)

POSTAL = {"US": r"^\d{5}(-\d{4})?$", "KZ": r"^\d{6}$", "DE": r"^\d{5}$", "GB": r"^[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}$",
          "FR": r"^\d{5}$", "RU": r"^\d{6}$", "CN": r"^\d{6}$", "JP": r"^\d{3}-\d{4}$", "CA": r"^[A-Z]\d[A-Z] ?\d[A-Z]\d$"}
ZONES = {"US": 3, "KZ": 1, "DE": 2, "GB": 2, "FR": 2, "RU": 1, "CN": 2, "JP": 3}
EXPRESS_SURCHARGE = [5.0, 9.0, 14.0]  # надбавка за каждые 10 кг: 0–9, 10–19, 20–29 кг
SHIPMENTS: dict = {}
NEXT = {"id": 1}


class ShipmentIn(BaseModel):
    country: str = Field(description="Страна назначения, код ISO 3166-1 alpha-2 (US, KZ, DE, GB, FR, RU, CN, JP, CA)")
    postal_code: str = Field(max_length=10, description="Почтовый индекс в формате страны назначения")
    weight_kg: float = Field(gt=0, le=70, description="Вес посылки в килограммах")
    service: str = Field(description="Тип доставки: standard или express")


@app.post("/shipments", status_code=201, summary="Оформить отправление")
def create_shipment(s: ShipmentIn):
    pattern = POSTAL.get(s.country)
    if pattern is None:
        raise HTTPException(422, "unsupported country")
    if not re.match(pattern, s.postal_code):
        raise HTTPException(422, "invalid postal code for country")
    if s.service not in ("standard", "express"):
        raise HTTPException(422, "unknown service")
    zone = ZONES[s.country]  # BUG-S01 CWE-20 medium
    cost = 4.0 * zone + 1.5 * s.weight_kg
    if s.service == "express":
        cost += EXPRESS_SURCHARGE[int(s.weight_kg // 10)]  # BUG-S02 CWE-129 medium
    sid = NEXT["id"]; NEXT["id"] += 1
    SHIPMENTS[sid] = {"id": sid, **s.model_dump(), "cost": round(cost, 2), "status": "created"}
    chain(f"ship{sid}", "create")
    return SHIPMENTS[sid]


@app.get("/shipments/{id}", summary="Получить отправление")
def get_shipment(id: int):
    if id not in SHIPMENTS:
        raise HTTPException(404, "not found")
    chain(f"ship{id}", "read")
    return SHIPMENTS[id]


@app.post("/shipments/{id}/label", summary="Сформировать этикетку")
def make_label(id: int):
    if id not in SHIPMENTS:
        raise HTTPException(404, "not found")
    s = SHIPMENTS[id]
    s["status"] = "labeled"
    s["label"] = f"{s['country']}-{s['postal_code'].replace(' ', '')}-{id:06d}"
    chain(f"ship{id}", "label")
    return s


@app.post("/shipments/{id}/dispatch", summary="Передать отправление в доставку")
def dispatch(id: int):
    if id not in SHIPMENTS:
        raise HTTPException(404, "not found")
    s = SHIPMENTS[id]
    route = s["label"].split("-")  # BUG-S03 CWE-754 deep
    s["status"] = "dispatched"
    chain(f"ship{id}", "dispatch")
    return {**s, "route": route}


@app.delete("/shipments/{id}", status_code=204, summary="Отменить отправление")
def cancel(id: int):
    if id not in SHIPMENTS:
        raise HTTPException(404, "not found")
    del SHIPMENTS[id]
    chain(f"ship{id}", "delete")


@app.get("/rates", summary="Тариф за килограмм для веса")
def rates(weight_kg: float = Query(..., ge=0, le=70, description="Вес посылки в килограммах")):
    per_kg = 12.0 / weight_kg  # BUG-S04 CWE-369 shallow
    return {"weight_kg": weight_kg, "per_kg": round(per_kg, 2)}
