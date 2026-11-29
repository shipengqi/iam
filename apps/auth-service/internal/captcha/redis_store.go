package captcha

// 生产 Redis 后端与共享 Store 实现统一定义在 captcha.go：
// NewRedisStore(rdb) 构造 onetime.New(NewRedisBackend(rdb), ...) 并交给 NewStore，
// Verify / VerifyWithValue 两个消费点共用同一组四态语义，不再各自 GETDEL。
//
// 本文件保留用于承载后端专属说明，避免历史调用方误以为 Redis 仍走独立实现。
