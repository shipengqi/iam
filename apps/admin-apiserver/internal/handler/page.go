package handler

import (
	"net/http"
	"strconv"
)

func parsePage(req *http.Request) (offset, limit int) {
	offset, _ = strconv.Atoi(req.URL.Query().Get("offset"))
	limit, _ = strconv.Atoi(req.URL.Query().Get("limit"))
	if limit == 0 {
		limit = 20
	}
	return offset, limit
}
