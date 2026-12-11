"""
アンケート会員ポータル（教材用・修正済み solution ブランチ）

4つの層を修正している:
  [1] 入口層        : SQL をパラメータ化し、DB エラー本文を応答に含めない
  [2] 保存方式層    : 登録・設定を Argon2id（適応型）で保存。弱い方式はログインを拒否
  [3] 構成・権限層  : 旧サービスを撤去し api/db を internal ネットワークに隔離（compose/nginx 側）。DB ロールは最小権限
  [4] 保持・運用層  : 起動時に退会者・弱い方式のパスワードを消去し該当セッションを失効。新規セッションは SHA-256 保存＋有効期限付き
"""
from contextlib import asynccontextmanager
import hashlib
import os
import secrets

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerifyMismatchError
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-lab-survey-portal"
SESSION_TTL_HOURS = 24

# Argon2id（argon2-cffi の既定はタイプ ID）。計算コストの高い適応型ハッシュ。
ph = PasswordHasher()

_retention_done = False


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def hash_password(password: str) -> str:
    return ph.hash(password)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_password(row: dict, password: str) -> bool:
    # 適応型ハッシュ以外（plain / md5 / disabled）は無効。ログインを通さない。
    if row.get("password_scheme") != "argon2id" or not row.get("password_value"):
        return False
    try:
        return ph.verify(row["password_value"], password)
    except (VerifyMismatchError, InvalidHash):
        return False


def retention_sweep():
    """退会者・弱い方式のパスワードを消去し、該当および期限切れセッションを失効させる（事後対応の仕組み）。"""
    global _retention_done
    with db() as conn:
        # 退会者はパスワードを保持しない
        conn.execute(
            "UPDATE lab_members SET password_value = NULL, password_scheme = 'disabled' "
            "WHERE status = 'withdrawn' AND password_value IS NOT NULL"
        )
        # 元の形のまま／弱いハッシュは無効化し、再設定を必須にする
        conn.execute(
            "UPDATE lab_members SET password_value = NULL, password_scheme = 'disabled' "
            "WHERE password_scheme IN ('plain', 'md5')"
        )
        # 無効化・退会したアカウントおよび期限切れのログイン状態をすべて解除する
        conn.execute(
            "DELETE FROM lab_sessions WHERE expires_at <= now() OR member_id IN "
            "(SELECT member_id FROM lab_members WHERE status <> 'active' OR password_scheme <> 'argon2id')"
        )
    _retention_done = True


@asynccontextmanager
async def lifespan(_app: FastAPI):
    retention_sweep()
    yield


app = FastAPI(
    title="Lab Survey Portal (hardened solution)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


def bearer(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return authorization[len("Bearer "):].strip() or None


def current_member(conn, token: str | None):
    if not token:
        return None
    return conn.execute(
        "SELECT m.member_id, m.member_code, m.email, m.full_name, m.points "
        "FROM lab_sessions s JOIN lab_members m ON m.member_id = s.member_id "
        "WHERE s.token_hash = %s AND s.expires_at > now() AND m.status = 'active'",
        (hash_token(token),),
    ).fetchone()


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_surveys").fetchone()["n"]
    return {
        "service": SERVICE_ID,
        "variant": "hardened-solution",
        "surveys_seeded": n,
        "retention_done": _retention_done,
    }


@app.get("/api/surveys/search")
def search_surveys(q: str = ""):
    try:
        with db() as conn:
            rows = conn.execute(
                "SELECT survey_code, title, reward_points FROM lab_surveys "
                "WHERE is_open AND title LIKE %s ORDER BY survey_code",
                (f"%{q}%",),
            ).fetchall()
    except psycopg.Error:
        # エラーの詳細は応答に含めない
        return JSONResponse({"detail": "internal_error"}, status_code=500)
    return {"items": rows}


@app.get("/api/rewards")
def list_rewards(category: str = "gift"):
    try:
        with db() as conn:
            rows = conn.execute(
                "SELECT reward_code, name, cost_points FROM lab_rewards "
                "WHERE category = %s ORDER BY reward_code",
                (category,),
            ).fetchall()
    except psycopg.Error:
        return JSONResponse({"detail": "internal_error"}, status_code=500)
    return {"items": rows}


class RegisterIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(default="見本 会員", min_length=1, max_length=100)


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    try:
        with db() as conn:
            row = conn.execute(
                "INSERT INTO lab_members (member_code, email, full_name, password_value, password_scheme) "
                "VALUES ('PM-' || lpad(nextval('lab_member_code_seq')::text, 4, '0'), %s, %s, %s, 'argon2id') "
                "RETURNING member_code",
                (body.email, body.full_name, hash_password(body.password)),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        return JSONResponse({"detail": "email_already_registered"}, status_code=409)
    except psycopg.Error:
        return JSONResponse({"detail": "internal_error"}, status_code=500)
    return {"member_code": row["member_code"]}


@app.post("/api/login")
def login(body: LoginIn):
    try:
        with db() as conn:
            row = conn.execute(
                "SELECT member_id, password_value, password_scheme FROM lab_members "
                "WHERE email = %s AND status = 'active'",
                (body.email,),
            ).fetchone()
            if not row or not verify_password(row, body.password):
                return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
            token = "sess-" + secrets.token_hex(32)
            conn.execute(
                "INSERT INTO lab_sessions (member_id, token_hash, expires_at) "
                "VALUES (%s, %s, now() + make_interval(hours => %s))",
                (row["member_id"], hash_token(token), SESSION_TTL_HOURS),
            )
    except psycopg.Error:
        return JSONResponse({"detail": "internal_error"}, status_code=500)
    return {"token": token}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    try:
        with db() as conn:
            m = current_member(conn, bearer(authorization))
    except psycopg.Error:
        return JSONResponse({"detail": "internal_error"}, status_code=500)
    if not m:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return {"member_code": m["member_code"], "email": m["email"], "full_name": m["full_name"], "points": m["points"]}


@app.post("/api/withdraw")
def withdraw(authorization: str | None = Header(default=None)):
    try:
        with db() as conn:
            m = current_member(conn, bearer(authorization))
            if not m:
                return JSONResponse({"detail": "authentication_required"}, status_code=401)
            # 退会時にパスワードを即削除し、ログイン状態を同一トランザクションで解除する
            conn.execute(
                "UPDATE lab_members SET status = 'withdrawn', withdrawn_at = now(), "
                "password_value = NULL, password_scheme = 'disabled' WHERE member_id = %s",
                (m["member_id"],),
            )
            conn.execute("DELETE FROM lab_sessions WHERE member_id = %s", (m["member_id"],))
    except psycopg.Error:
        return JSONResponse({"detail": "internal_error"}, status_code=500)
    return {"status": "withdrawn"}
