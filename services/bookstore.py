"""Сервис «Книжный магазин»: каталог книг с ценами в разных валютах.

Заложенные дефекты помечены комментарием «BUG-<id> <CWE> <глубина>» на той же
строке, где возникает сбой. Глубина: shallow — достижим почти любыми данными,
соответствующими схеме; medium — нужны семантически корректные значения;
deep — нужны корректные значения и предшествующие запросы (цепочка).
"""
import datetime as dt
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from services.common import chain, install

app = FastAPI(title="Bookstore API", version="1.0",
              description="Каталог книг магазина. Цены хранятся в валюте, указанной при создании книги.")
install(app)

RATES = {"USD": 1.0, "EUR": 0.92, "GBP": 0.79, "KZT": 505.0, "RUB": 92.0, "CNY": 7.2, "JPY": 151.0}
AGE_LABELS = ["new", "recent", "modern", "established", "classic-1", "classic-2",
              "classic-3", "classic-4", "classic-5", "classic-6"]
BOOKS: dict = {}
NEXT = {"id": 1}


def isbn13_ok(s: str) -> bool:
    d = [c for c in s if c.isdigit()]
    if len(d) != 13 or not s.replace("-", "").isdigit():
        return False
    total = sum(int(c) * (1 if i % 2 == 0 else 3) for i, c in enumerate(d[:12]))
    return (10 - total % 10) % 10 == int(d[12])


class BookIn(BaseModel):
    isbn: str = Field(description="ISBN-13 книги с корректной контрольной цифрой, допускаются дефисы (например 978-0-306-40615-7)")
    title: str = Field(min_length=1, max_length=200, description="Название книги")
    price: float = Field(gt=0, description="Цена за экземпляр в указанной валюте")
    currency: str = Field(description="Код валюты ISO 4217: USD, EUR, GBP, KZT, RUB, CNY или JPY")
    published: dt.date = Field(description="Дата первой публикации книги (не в будущем)")


class Restock(BaseModel):
    quantity: int = Field(gt=0, le=10000, description="Количество поступивших экземпляров")


class PriceUpdate(BaseModel):
    discount_percent: int = Field(ge=0, le=90, description="Скидка в процентах от текущей цены")


def _validate(b: BookIn):
    if not isbn13_ok(b.isbn):
        raise HTTPException(422, "invalid ISBN-13")
    if b.currency not in RATES:
        raise HTTPException(422, "unsupported currency")
    if b.published > dt.date.today():
        raise HTTPException(422, "publication date in the future")


@app.post("/books", status_code=201, summary="Добавить книгу в каталог")
def create_book(book: BookIn):
    _validate(book)
    years = dt.date.today().year - book.published.year
    label = AGE_LABELS[years // 10]  # BUG-B01 CWE-129 medium
    bid = NEXT["id"]; NEXT["id"] += 1
    BOOKS[bid] = {"id": bid, **book.model_dump(mode="json"), "stock": 0, "age_label": label}
    chain(f"book{bid}", "create")
    return BOOKS[bid]


@app.get("/books", summary="Список книг постранично")
def list_books(limit: int = Query(10, ge=0, le=100, description="Размер страницы"),
               offset: int = Query(0, ge=0, description="Смещение от начала списка")):
    page_no = offset // limit  # BUG-B02 CWE-369 shallow
    items = list(BOOKS.values())[offset:offset + limit]
    return {"page": page_no, "items": items}


@app.get("/books/search", summary="Поиск книг по словам названия")
def search_books(q: str = Query(..., max_length=100, description="Поисковый запрос: одно или несколько слов названия")):
    first_word = q.split()[0].lower()  # BUG-B03 CWE-129 shallow
    return [b for b in BOOKS.values() if first_word in b["title"].lower()]


@app.get("/books/{id}", summary="Получить книгу")
def get_book(id: int):
    if id not in BOOKS:
        raise HTTPException(404, "not found")
    chain(f"book{id}", "read")
    return BOOKS[id]


@app.post("/books/{id}/restock", summary="Пополнить запас книги")
def restock(id: int, body: Restock):
    if id not in BOOKS:
        raise HTTPException(404, "not found")
    BOOKS[id]["stock"] += body.quantity
    chain(f"book{id}", "restock")
    return BOOKS[id]


@app.put("/books/{id}/price", summary="Применить скидку к цене книги")
def update_price(id: int, body: PriceUpdate):
    if id not in BOOKS:
        raise HTTPException(404, "not found")
    book = BOOKS[id]
    new_price = round(book["price"] * (100 - body.discount_percent) / 100, 2)
    revenue_per_unit = new_price * book["stock"] / book["stock"]  # BUG-B04 CWE-369 deep
    book["price"] = new_price
    chain(f"book{id}", "update")
    return {**book, "revenue_per_unit": revenue_per_unit}


@app.get("/books/{id}/price", summary="Цена книги в другой валюте")
def convert_price(id: int, to: str = Query(..., description="Код валюты ISO 4217, в которую пересчитать цену")):
    if id not in BOOKS:
        raise HTTPException(404, "not found")
    book = BOOKS[id]
    if to not in RATES:
        raise HTTPException(422, "unsupported currency")
    usd = book["price"] / RATES[book["currency"]]
    return {"currency": to, "price": round(usd * RATES[to], 2)}


@app.delete("/books/{id}", status_code=204, summary="Удалить книгу")
def delete_book(id: int):
    if id not in BOOKS:
        raise HTTPException(404, "not found")
    del BOOKS[id]
    chain(f"book{id}", "delete")
