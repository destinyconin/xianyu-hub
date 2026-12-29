-- =====================================================================
-- 用户系统、邀请码注册、会话管理与多用户资源归属隔离（SQLite 方言）
-- =====================================================================

CREATE TABLE users (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    username                TEXT    NOT NULL UNIQUE,          -- 规范化小写用户名
    display_name            TEXT    NOT NULL DEFAULT '',
    email                   TEXT,
    password_hash           TEXT    NOT NULL,                 -- pbkdf2_sha256$<iters>$<salt_hex>$<dk_hex>
    role                    TEXT    NOT NULL DEFAULT 'user',  -- admin | user
    status                  TEXT    NOT NULL DEFAULT 'active',-- active | disabled
    invited_by              BIGINT  REFERENCES users(id) ON DELETE SET NULL,
    invite_code_used        TEXT,
    last_login_at           BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);
CREATE INDEX ix_users_role_status ON users (role, status);

CREATE TABLE invite_codes (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    code                    TEXT    NOT NULL UNIQUE,          -- 大写唯一邀请码
    note                    TEXT,
    created_by              BIGINT  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_uses                BIGINT  NOT NULL DEFAULT 1,
    used_count              BIGINT  NOT NULL DEFAULT 0,
    expires_at              BIGINT,                           -- NULL 表示永不过期
    revoked                 BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);
CREATE INDEX ix_invite_codes_active ON invite_codes (revoked, expires_at);

CREATE TABLE invite_redemptions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    invite_code_id          BIGINT  NOT NULL REFERENCES invite_codes(id) ON DELETE CASCADE,
    user_id                 BIGINT  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    used_at                 BIGINT  NOT NULL
);
CREATE INDEX ix_invite_redemptions_code ON invite_redemptions (invite_code_id);

CREATE TABLE user_sessions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash              TEXT    NOT NULL UNIQUE,          -- SHA-256 hex，不明文存库
    user_id                 BIGINT  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_agent              TEXT,
    ip_addr                 TEXT,
    expires_at              BIGINT  NOT NULL,
    revoked_at              BIGINT,
    created_at              BIGINT  NOT NULL,
    last_seen_at            BIGINT  NOT NULL
);
CREATE INDEX ix_user_sessions_user ON user_sessions (user_id, revoked_at);
CREATE INDEX ix_user_sessions_expires ON user_sessions (expires_at);

-- 资源归属隔离：为账号、卡密分组、回复规则、知识片段补充 owner_user_id
ALTER TABLE accounts ADD COLUMN owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE card_groups ADD COLUMN owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE reply_rules ADD COLUMN owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE knowledge_snippets ADD COLUMN owner_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX ix_accounts_owner ON accounts (owner_user_id);
CREATE INDEX ix_card_groups_owner ON card_groups (owner_user_id);
CREATE INDEX ix_reply_rules_owner ON reply_rules (owner_user_id);
CREATE INDEX ix_knowledge_owner ON knowledge_snippets (owner_user_id);

-- 租户内唯一约束（不同用户可使用同名账号/卡密分组，防止跨租户 409 冲突与名称枚举）
CREATE UNIQUE INDEX ux_accounts_owner_name ON accounts (COALESCE(owner_user_id, 0), name);
CREATE UNIQUE INDEX ux_card_groups_owner_name ON card_groups (COALESCE(owner_user_id, 0), name);
