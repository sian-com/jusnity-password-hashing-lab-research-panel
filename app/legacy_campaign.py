"""
以前運営していた別サービス（旧キャンペーンサイト）の教材用の最小構成（脆弱な main ブランチ）

運営を終えたあとも公開されたまま残り、本体と同じ種類の不具合を抱え、
本体の会員表を読める DB ロールで接続している、という構造を架空データで再現する。
"""
import os

import psycopg
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-lab-legacy-campaign"

app = FastAPI(title="Lab Legacy Campaign Site (vulnerable main)")


@app.get("/ready")
@app.get("/campaign/ready")
def ready():
    return {"service": SERVICE_ID, "variant": "vulnerable-main"}


@app.get("/campaign/search")
def search_campaigns(q: str = ""):
    # 本体の検索機能と同じ種類の不具合（入力を SQL 文字列に直接埋め込む）
    sql = (
        "SELECT campaign_code, title FROM lab_campaign_entries "
        f"WHERE title LIKE '%{q}%' ORDER BY campaign_code"
    )
    try:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
            rows = conn.execute(sql).fetchall()
    except psycopg.Error as e:
        return JSONResponse({"detail": f"query failed: {e}"}, status_code=500)
    return {"items": rows}
