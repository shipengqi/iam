-- 安全模型已有新写入后不允许丢弃生命周期/代际。恢复必须使用已验证备份。
DO $$ BEGIN RAISE EXCEPTION 'B1 is irreversible: restore the verified pre-migration backup'; END $$;
