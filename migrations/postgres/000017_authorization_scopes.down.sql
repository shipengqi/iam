DO $$ BEGIN RAISE EXCEPTION 'B2 downgrade would restore name-based privilege escalation; restore a verified backup instead'; END $$;
