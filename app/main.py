"""
アンケート会員ポータル（教材用・脆弱な main ブランチ）

公式発表で公表された構造（検索機能の不具合、別の機能にも同じ不具合、
一部のパスワードを元の形のまま保存、退会者のパスワードの保持）を、
架空データだけで再現する最小構成。実在のシステムの実装を写したものではない。
"""
import hashlib
import os
import secrets

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-lab-survey-portal"

app = FastAPI(title="Lab Survey Portal (vulnerable main)")


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


# --- パスワードの扱い（脆弱） -------------------------------------------------
# 古い仕組みから移した会員は password_scheme='plain'（元の形のまま）。
# 現在の登録処理は MD5（ソルトなし・1回）で保存する。2つの方式が混在している。

def fast_hash(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def check_password(row: dict, password: str) -> bool:
    if row["password_scheme"] == "plain":
        return row["password_value"] == password
    if row["password_scheme"] == "md5":
        return row["password_value"] == fast_hash(password)
    return False


def bearer(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return authorization[len("Bearer "):].strip() or None


def current_member(conn, token: str | None):
    if not token:
        return None
    # セッションの値もそのまま保存しており、有効期限・失効の仕組みもない
    return conn.execute(
        "SELECT m.member_id, m.member_code, m.email, m.full_name, m.points "
        "FROM lab_sessions s JOIN lab_members m ON m.member_id = s.member_id "
        "WHERE s.token = %s AND m.status = 'active'",
        (token,),
    ).fetchone()


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_surveys").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": "vulnerable-main", "surveys_seeded": n}


# --- 入口：検索機能（脆弱） ---------------------------------------------------
@app.get("/api/surveys/search")
def search_surveys(q: str = ""):
    # 入力を SQL 文字列に直接埋め込んでいる（公式発表は脆弱性の種類を公表していない。教材では仮に SQL インジェクションとする）
    sql = (
        "SELECT survey_code, title, reward_points FROM lab_surveys "
        f"WHERE is_open AND title LIKE '%{q}%' ORDER BY survey_code"
    )
    try:
        with db() as conn:
            rows = conn.execute(sql).fetchall()
    except psycopg.Error as e:
        # エラーの詳細をそのまま返している
        return JSONResponse({"detail": f"query failed: {e}"}, status_code=500)
    return {"items": rows}


# --- 検索とは別の機能にも同じ不具合 -------------------------------------------
@app.get("/api/rewards")
def list_rewards(category: str = "gift"):
    sql = (
        "SELECT reward_code, name, cost_points FROM lab_rewards "
        f"WHERE category = '{category}' ORDER BY reward_code"
    )
    try:
        with db() as conn:
            rows = conn.execute(sql).fetchall()
    except psycopg.Error as e:
        return JSONResponse({"detail": f"query failed: {e}"}, status_code=500)
    return {"items": rows}


class RegisterIn(BaseModel):
    email: str
    password: str
    full_name: str = "見本 会員"


class LoginIn(BaseModel):
    email: str
    password: str


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    try:
        with db() as conn:
            row = conn.execute(
                "INSERT INTO lab_members (member_code, email, full_name, password_value, password_scheme) "
                "VALUES ('PM-' || lpad(nextval('lab_member_code_seq')::text, 4, '0'), %s, %s, %s, 'md5') "
                "RETURNING member_code",
                (body.email, body.full_name, fast_hash(body.password)),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        return JSONResponse({"detail": "email_already_registered"}, status_code=409)
    return {"member_code": row["member_code"]}


@app.post("/api/login")
def login(body: LoginIn):
    with db() as conn:
        row = conn.execute(
            "SELECT member_id, password_value, password_scheme FROM lab_members "
            "WHERE email = %s AND status = 'active'",
            (body.email,),
        ).fetchone()
        if not row or not check_password(row, body.password):
            return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
        token = "sess-" + secrets.token_hex(16)
        conn.execute("INSERT INTO lab_sessions (member_id, token) VALUES (%s, %s)", (row["member_id"], token))
    return {"token": token}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    with db() as conn:
        m = current_member(conn, bearer(authorization))
    if not m:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return {"member_code": m["member_code"], "email": m["email"], "full_name": m["full_name"], "points": m["points"]}


@app.post("/api/withdraw")
def withdraw(authorization: str | None = Header(default=None)):
    with db() as conn:
        m = current_member(conn, bearer(authorization))
        if not m:
            return JSONResponse({"detail": "authentication_required"}, status_code=401)
        # 退会後も会員情報をパスワードごと保持している（退会から1年間）
        conn.execute(
            "UPDATE lab_members SET status = 'withdrawn', withdrawn_at = now() WHERE member_id = %s",
            (m["member_id"],),
        )
    return {"status": "withdrawn"}
