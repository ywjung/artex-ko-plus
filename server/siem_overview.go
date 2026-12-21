package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

// securitySourceOverview serves the in-app SIEM overview of one enabled
// OpenSearch connection: read-only aggregations over its saved streams.
//
//	GET /api/purple/sources/{sourceID}/overview?range=24h&tz=540&index=practice-juice-shop-*
//
// range is 1h, 24h, 7d or 30d; tz is the viewer's UTC offset in minutes east;
// index, when given, must be one of the connection's saved stream indexes.
func (s *Server) securitySourceOverview(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "sourceID")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "연결 ID를 확인해 주세요")
		return
	}
	query := r.URL.Query()
	req := securitysource.OverviewRequest{Range: query.Get("range"), Index: query.Get("index")}
	if tz := query.Get("tz"); tz != "" {
		offset, err := strconv.Atoi(tz)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "시간대 오프셋을 확인해 주세요")
			return
		}
		req.OffsetMinutes = offset
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	source, err := pg.GetSecuritySource(r.Context(), id)
	if err != nil {
		sourceError(w, err)
		return
	}
	if !securitysource.IsOpenSearch(source.Config) {
		writeErr(w, http.StatusBadRequest, "SIEM 개요는 OpenSearch 연결에서만 볼 수 있습니다")
		return
	}
	if !source.Enabled || !source.CredentialSet {
		writeErr(w, http.StatusConflict, "사용 중이고 인증 정보가 저장된 연결만 볼 수 있습니다. 로그 연결에서 확인해 주세요")
		return
	}
	auth, err := s.securitySourceCredentials(source)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := securitysource.OpenSearchOverview(ctx, source.Config, auth, req)
	if err != nil {
		if errors.Is(err, securitysource.ErrInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
		} else {
			writeErr(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
