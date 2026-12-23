package admin

import (
	"net/http"
	"strconv"
)

const maxAdminListPage = 250

type adminListPagination struct {
	Page  int `json:"page"`
	Limit int `json:"limit"`
	Total int `json:"total"`
	Pages int `json:"pages"`
}

func adminPageParams(r *http.Request) (int, int, int, bool) {
	page, limit := 1, maxAdminListPage
	for key, target := range map[string]*int{"page": &page, "limit": &limit} {
		values, exists := r.URL.Query()[key]
		if !exists {
			continue
		}
		if len(values) != 1 {
			return 0, 0, 0, false
		}
		value, err := strconv.Atoi(values[0])
		if err != nil || value < 1 {
			return 0, 0, 0, false
		}
		*target = value
	}
	if limit > maxAdminListPage || page-1 > int(^uint(0)>>1)/limit {
		return 0, 0, 0, false
	}
	return page, limit, (page - 1) * limit, true
}
