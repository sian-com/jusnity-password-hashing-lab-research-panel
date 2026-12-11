-- 教材用の架空データ（実在の人物・会社・サービスとは関係ありません）
-- solution ブランチ：会員表の初期データは main と同じ（弱い方式を含む）。
-- アプリ起動時の retention_sweep が退会者・弱い方式を無効化する。DB ロールは最小権限。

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
    password_scheme  TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active',
    withdrawn_at     TIMESTAMPTZ,
    points           INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE SEQUENCE lab_member_code_seq START 7;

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
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL DEFAULT now() + interval '24 hours'
);

-- 事故の前から続いているログイン状態（SHA-256 表現・起動時の retention_sweep で失効させる）
INSERT INTO lab_sessions (member_id, token_hash) VALUES
 (2, '9dbfcdd818db8eb24434369be16404dac3b5e725d23ff56d5404fe1230b13f4b'),
 (4, '580d3d480b89af58cab62111598911e8873fe23dda89cb37294246f10c7335b3');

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

CREATE TABLE lab_campaign_entries (
    entry_id       SERIAL PRIMARY KEY,
    campaign_code  TEXT NOT NULL,
    title          TEXT NOT NULL,
    member_id      INTEGER
);

INSERT INTO lab_campaign_entries (campaign_code, title, member_id) VALUES
 ('CP-2019-01', '春の見本キャンペーン（終了）', 1),
 ('CP-2019-02', '夏の見本キャンペーン（終了）', 2);

-- 最小権限：PUBLIC の既定権限を外し、アプリロールに必要な操作だけを与える
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

-- 本体アプリのロール：スーパーユーザーにしない。必要な表の必要な操作だけ。
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_surveys, lab_rewards TO lab_app;
GRANT SELECT, INSERT, UPDATE ON lab_members TO lab_app;
GRANT SELECT, INSERT, DELETE ON lab_sessions TO lab_app;
GRANT USAGE ON SEQUENCE lab_member_code_seq, lab_members_member_id_seq, lab_sessions_session_id_seq TO lab_app;
-- 会員表の削除や、旧キャンペーン表への権限は与えない（lab_campaign_entries へのアクセス権なし）

-- 旧キャンペーンサイトのロールは残すが、本体の会員表を読める権限は剥奪（旧サイト自体は撤去済み）
CREATE ROLE legacy_app LOGIN PASSWORD 'legacy_app_demo_pass';
GRANT USAGE ON SCHEMA public TO legacy_app;
GRANT SELECT ON lab_campaign_entries TO legacy_app;
