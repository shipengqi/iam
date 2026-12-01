-- E2: registered Back-Channel Logout endpoint per OIDC client.
ALTER TABLE apps ADD COLUMN IF NOT EXISTS back_channel_logout_uri VARCHAR(2048) NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN IF NOT EXISTS back_channel_logout_session_required BOOLEAN NOT NULL DEFAULT FALSE;
