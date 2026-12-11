-- 教材用の架空データ（実在の人物・会社・サービスとは関係ありません）
-- 脆弱な main ブランチ：パスワードの保存方式が混在し、退会者のパスワードも残り、
-- 旧キャンペーンサイト用のロールが会員表を読める状態。

CREATE TABLE lab_members (
    member_id        SERIAL PRIMARY KEY,
    member_code      TEXT NOT NULL UNIQUE,
    email            TEXT NOT NULL UNIQUE,
    full_name        TEXT NOT NULL,
    gender           TEXT,
    postal_code      TEXT,
    address          TEXT,
    phone            TEXT,
    password_value   TEXT,
    password_scheme  TEXT NOT NULL,           -- 'plain'（元の形のまま）または 'md5'（ソルトなし・1回）
    status           TEXT NOT NULL DEFAULT 'active',
    withdrawn_at     TIMESTAMPTZ,
    points           INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE SEQUENCE lab_member_code_seq START 7;

-- 古い仕組みから移した会員は元の形のまま、それ以降の会員は MD5（ソルトなし）で保存されている
INSERT INTO lab_members (member_code, email, full_name, gender, postal_code, address, phone, password_value, password_scheme, status, withdrawn_at, points) VALUES
 ('PM-0001', 'taro.yamada@example.invalid',    '山田 太郎', '男性', '000-0001', '東京都サンプル区1-1', '090-0000-0011', 'Plain-Lab-Pass-01',               'plain', 'active',    NULL,                     120),
 ('PM-0002', 'hanako.sato@example.invalid',    '佐藤 花子', '女性', '000-0002', '東京都サンプル区2-2', '090-0000-0012', md5('sakura2024'),                 'md5',   'active',    NULL,                     340),
 ('PM-0003', 'ichiro.suzuki@example.invalid',  '鈴木 一郎', '男性', '000-0003', '東京都サンプル区3-3', '090-0000-0013', md5('sakura2024'),                 'md5',   'active',    NULL,                     80),
 ('PM-0004', 'misaki.ito@example.invalid',     '伊藤 美咲', '女性', '000-0004', '東京都サンプル区4-4', '090-0000-0014', md5('Lab-Long-Phrase-2026'),       'md5',   'active',    NULL,                     510),
 ('PM-0005', 'kenta.watanabe@example.invalid', '渡辺 健太', '男性', '000-0005', '東京都サンプル区5-5', '090-0000-0015', 'Plain-Lab-Pass-05',               'plain', 'withdrawn', '2026-06-30 10:00:00+09', 0),
 ('PM-0006', 'aya.nakamura@example.invalid',   '中村 彩',   '女性', '000-0006', '東京都サンプル区6-6', '090-0000-0016', md5('Lab-Withdrawn-Pass-06'),      'md5',   'withdrawn', '2026-09-15 10:00:00+09', 0);

CREATE TABLE lab_sessions (
    session_id  SERIAL PRIMARY KEY,
    member_id   INTEGER NOT NULL REFERENCES lab_members(member_id),
    token       TEXT NOT NULL UNIQUE,         -- ログインに使う値をそのまま保存している
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 事故の前から続いているログイン状態（架空）
INSERT INTO lab_sessions (member_id, token) VALUES
 (2, 'sess-lab-seed-0002'),
 (4, 'sess-lab-seed-0004');

CREATE TABLE lab_surveys (
    survey_code    TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    reward_points  INTEGER NOT NULL,
    is_open        BOOLEAN NOT NULL
);

INSERT INTO lab_surveys VALUES
 ('SV-101', '食品の購入に関するアンケート',     30, TRUE),
 ('SV-102', '通勤手段に関するアンケート',       20, TRUE),
 ('SV-103', '冷凍食品の利用頻度アンケート',     25, TRUE),
 ('SV-104', '受付を終えた旅行のアンケート',     40, FALSE);

CREATE TABLE lab_rewards (
    reward_code  TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    category     TEXT NOT NULL,
    cost_points  INTEGER NOT NULL
);

INSERT INTO lab_rewards VALUES
 ('RW-201', '見本ギフト券 500円分',   'gift',     500),
 ('RW-202', '見本ギフト券 1000円分',  'gift',     1000),
 ('RW-301', '見本団体への寄付 100円', 'donation', 100);

-- 以前運営していた別サービス（旧キャンペーンサイト）の表
CREATE TABLE lab_campaign_entries (
    entry_id       SERIAL PRIMARY KEY,
    campaign_code  TEXT NOT NULL,
    title          TEXT NOT NULL,
    member_id      INTEGER
);

INSERT INTO lab_campaign_entries (campaign_code, title, member_id) VALUES
 ('CP-2019-01', '春の見本キャンペーン（終了）', 1),
 ('CP-2019-02', '夏の見本キャンペーン（終了）', 2);

-- 本体アプリのロール：すべての表に全権限
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
GRANT ALL ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO lab_app;

-- 旧キャンペーンサイトのロール：運営を終えたあとも、本体の会員表を読める権限が残っている
CREATE ROLE legacy_app LOGIN PASSWORD 'legacy_app_demo_pass';
GRANT SELECT ON lab_campaign_entries, lab_members TO legacy_app;
