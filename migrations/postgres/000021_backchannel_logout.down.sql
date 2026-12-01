-- E2: removing the registration fields is a deliberate schema rollback;
-- queued logout notifications are kept in the independent Redis queue.
ALTER TABLE apps DROP COLUMN IF EXISTS back_channel_logout_session_required;
ALTER TABLE apps DROP COLUMN IF EXISTS back_channel_logout_uri;
