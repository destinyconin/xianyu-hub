-- 桌面本地版远程认证会话绑定（保持 SQLite 与 PostgreSQL 表结构一致）
ALTER TABLE user_sessions ADD COLUMN remote_session_enc BYTEA;
ALTER TABLE user_sessions ADD COLUMN remote_verified_at BIGINT;
