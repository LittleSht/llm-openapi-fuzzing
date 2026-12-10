"""Сервис «Платежи»: счета с IBAN и переводы между ними. Метки дефектов — как в bookstore.py."""
import datetime as dt
from decimal import ROUND_HALF_UP, Decimal

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from services.common import chain, install

app = FastAPI(title="Payments API", version="1.0",
              description="Счета клиентов и переводы между ними. Суммы хранятся с точностью до двух знаков.")
install(app)

CURRENCIES = {"USD", "EUR", "GBP", "KZT", "RUB", "CNY"}
FX = {("USD", "EUR"): 0.92, ("EUR", "USD"): 1.09, ("USD", "KZT"): 505.0, ("KZT", "USD"): 0.00198,
      ("EUR", "KZT"): 549.0, ("KZT", "EUR"): 0.00182, ("USD", "GBP"): 0.79, ("GBP", "USD"): 1.27,
      ("USD", "RUB"): 92.0, ("RUB", "USD"): 0.0109, ("USD", "CNY"): 7.2, ("CNY", "USD"): 0.139}
ACCOUNTS: dict = {}
TRANSFERS: list = []
NEXT = {"id": 1}


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not (15 <= len(s) <= 34) or not s[:2].isalpha() or not s[2:4].isdigit() or not s.isalnum():
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


class AccountIn(BaseModel):
    owner: str = Field(min_length=1, max_length=100, description="ФИО владельца счёта")
    iban: str = Field(description="Номер счёта IBAN с корректной контрольной суммой, например DE89370400440532013000")
    currency: str = Field(description="Валюта счёта ISO 4217: USD, EUR, GBP, KZT, RUB или CNY")


class TransferIn(BaseModel):
    from_account: int = Field(description="Идентификатор счёта-отправителя")
    to_account: int = Field(description="Идентификатор счёта-получателя")
    amount: float = Field(gt=0, description="Сумма перевода в валюте currency, не более двух знаков после запятой")
    currency: str = Field(description="Валюта перевода ISO 4217")
    reference: str = Field(max_length=35, description="Назначение платежа, до 35 символов")


@app.post("/accounts", status_code=201, summary="Открыть счёт")
def open_account(a: AccountIn):
    if not iban_ok(a.iban):
        raise HTTPException(422, "invalid IBAN")
    if a.currency not in CURRENCIES:
        raise HTTPException(422, "unsupported currency")
    aid = NEXT["id"]; NEXT["id"] += 1
    ACCOUNTS[aid] = {"id": aid, **a.model_dump(), "balance": 10000.0}
    chain(f"acc{aid}", "create")
    return ACCOUNTS[aid]


@app.get("/accounts/{id}", summary="Получить счёт")
def get_account(id: int):
    if id not in ACCOUNTS:
        raise HTTPException(404, "not found")
    chain(f"acc{id}", "read")
    return ACCOUNTS[id]


@app.post("/transfers", status_code=201, summary="Выполнить перевод между счетами")
def transfer(t: TransferIn):
    src, dst = ACCOUNTS.get(t.from_account), ACCOUNTS.get(t.to_account)
    if src is None or dst is None:
        raise HTTPException(404, "account not found")
    if t.currency not in CURRENCIES:
        raise HTTPException(422, "unsupported currency")
    amount = Decimal(str(t.amount)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)  # BUG-P01 CWE-1284 deep
    debit = amount if t.currency == src["currency"] else amount * Decimal(str(FX[(t.currency, src["currency"])]))  # BUG-P02 CWE-20 deep
    if debit > Decimal(str(src["balance"])):
        raise HTTPException(409, "insufficient funds")
    src["balance"] = float(Decimal(str(src["balance"])) - debit)
    dst["balance"] = float(Decimal(str(dst["balance"])) + amount)
    TRANSFERS.append({"from": t.from_account, "to": t.to_account, "amount": float(amount),
                      "date": dt.date.today().isoformat()})
    chain(f"acc{t.from_account}", "transfer")
    return TRANSFERS[-1]


@app.get("/accounts/{id}/statement", summary="Выписка по счёту за период")
def statement(id: int,
              date_from: dt.date = Query(..., description="Начало периода (включительно)"),
              date_to: dt.date = Query(..., description="Конец периода (включительно), не раньше начала")):
    if id not in ACCOUNTS:
        raise HTTPException(404, "not found")
    if date_to < date_from:
        raise HTTPException(422, "date_to before date_from")
    items = [x for x in TRANSFERS if id in (x["from"], x["to"])]
    per_day = sum(x["amount"] for x in items) / (date_to - date_from).days  # BUG-P03 CWE-369 deep
    owners = [ACCOUNTS[x["to"]]["owner"] for x in items]  # BUG-P04 CWE-672 deep
    chain(f"acc{id}", "statement")
    return {"account": id, "items": items, "avg_per_day": per_day, "counterparties": owners}


@app.get("/fx", summary="Курс обмена валют")
def fx_rate(base: str = Query(..., max_length=3, description="Исходная валюта ISO 4217"),
            quote: str = Query(..., max_length=3, description="Целевая валюта ISO 4217")):
    if base == quote:
        return {"base": base, "quote": quote, "rate": 1.0}
    return {"base": base, "quote": quote, "rate": FX[(base.upper(), quote.upper())]}  # BUG-P05 CWE-20 shallow


@app.delete("/accounts/{id}", status_code=204, summary="Закрыть счёт")
def close_account(id: int):
    if id not in ACCOUNTS:
        raise HTTPException(404, "not found")
    del ACCOUNTS[id]
    chain(f"acc{id}", "delete")
