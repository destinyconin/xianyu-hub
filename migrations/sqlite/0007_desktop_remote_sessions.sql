-- 桌面本地版远程认证会话绑定（仅桌面本地模式写入加密后的中心服务器 Session 凭证）
ALTER TABLE user_sessions ADD COLUMN remote_session_enc BLOB;
ALTER TABLE user_sessions ADD COLUMN remote_verified_at BIGINT;
