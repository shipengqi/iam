DO $$ BEGIN RAISE EXCEPTION 'Refusing to delete durable security events and operation receipts; restore a verified backup instead'; END $$;
