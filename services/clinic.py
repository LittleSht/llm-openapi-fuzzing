"""Сервис «Клиника»: запись пациентов к врачам. Метки дефектов — как в bookstore.py."""
import datetime as dt
import re

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from services.common import chain, install

app = FastAPI(title="Clinic Appointments API", version="1.0",
              description="Запись пациентов на приём. Приём ведётся по будням с 09:00 до 17:00, слоты по 30 минут.")
install(app)

DOCTORS = {"DR-0001": "cardiology", "DR-0002": "neurology", "DR-0003": "pediatrics",
           "DR-0004": "dermatology", "DR-0005": "oncology"}
SCHEDULE = {d: [True] * 16 for d in ["DR-0001", "DR-0002", "DR-0003", "DR-0004"]}
SPECIALTIES = {"cardiology": ["DR-0001"], "neurology": ["DR-0002"], "pediatrics": ["DR-0003"],
               "dermatology": ["DR-0004"], "oncology": ["DR-0005"]}
EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
APPTS: dict = {}
NEXT = {"id": 1}


class AppointmentIn(BaseModel):
    patient_email: str = Field(max_length=120, description="Электронная почта пациента")
    doctor_id: str = Field(description="Код врача в формате DR-NNNN (существуют DR-0001 … DR-0005)")
    date: dt.date = Field(description="Дата приёма: рабочий день (пн–пт) в ближайшие 90 дней")
    time: str = Field(description="Время начала приёма ЧЧ:ММ с 09:00 до 17:00, кратно 30 минутам")


class Reschedule(BaseModel):
    date: dt.date = Field(description="Новая дата приёма: рабочий день в ближайшие 90 дней")


def _check_date(d: dt.date):
    today = dt.date.today()
    if not (today < d <= today + dt.timedelta(days=90)) or d.weekday() >= 5:
        raise HTTPException(422, "date must be a weekday within the next 90 days")


@app.post("/appointments", status_code=201, summary="Записать пациента на приём")
def create_appointment(a: AppointmentIn):
    if not EMAIL.match(a.patient_email):
        raise HTTPException(422, "invalid email")
    if a.doctor_id not in DOCTORS:
        raise HTTPException(422, "unknown doctor")
    _check_date(a.date)
    m = TIME.match(a.time)
    if not m:
        raise HTTPException(422, "invalid time")
    minutes = int(m.group(1)) * 60 + int(m.group(2))
    if minutes < 540 or minutes > 1020 or minutes % 30:
        raise HTTPException(422, "time outside working hours")
    slots = SCHEDULE[a.doctor_id]  # BUG-C01 CWE-20 medium
    slot = slots[(minutes - 540) // 30]  # BUG-C02 CWE-129 medium
    if not slot:
        raise HTTPException(409, "slot taken")
    aid = NEXT["id"]; NEXT["id"] += 1
    APPTS[aid] = {"id": aid, **a.model_dump(mode="json"), "status": "booked"}
    chain(f"appt{aid}", "create")
    return APPTS[aid]


@app.get("/appointments/{id}", summary="Получить запись")
def get_appointment(id: int):
    if id not in APPTS:
        raise HTTPException(404, "not found")
    chain(f"appt{id}", "read")
    return APPTS[id]


@app.post("/appointments/{id}/confirm", summary="Подтвердить запись")
def confirm(id: int):
    if id not in APPTS:
        raise HTTPException(404, "not found")
    APPTS[id]["status"] = "confirmed"
    chain(f"appt{id}", "confirm")
    return APPTS[id]


@app.patch("/appointments/{id}", summary="Перенести запись на другую дату")
def reschedule(id: int, body: Reschedule):
    if id not in APPTS:
        raise HTTPException(404, "not found")
    _check_date(body.date)
    appt = APPTS[id]
    if appt["status"] == "confirmed":
        reminder = body.date.replace(day=body.date.day + 3)  # BUG-C03 CWE-20 deep
        appt["reminder_ref"] = reminder.isoformat()
    appt["date"] = body.date.isoformat()
    chain(f"appt{id}", "update")
    return appt


@app.delete("/appointments/{id}", status_code=204, summary="Отменить запись")
def cancel(id: int):
    if id not in APPTS:
        raise HTTPException(404, "not found")
    del APPTS[id]
    chain(f"appt{id}", "delete")


@app.get("/doctors", summary="Врачи по специальности")
def doctors(specialty: str = Query(..., max_length=50, description="Медицинская специальность, например cardiology")):
    ids = SPECIALTIES[specialty.strip().lower()]  # BUG-C04 CWE-20 shallow
    return [{"id": d, "specialty": DOCTORS[d]} for d in ids]
