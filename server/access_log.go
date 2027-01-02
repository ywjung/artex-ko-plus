package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// 접속 기록.
//
// 계정 하나(ARTEX)를 여럿이 함께 쓰므로 「누가 했는가」는 계정으로 가려낼 수 없다. 대신 로그인과 상태를
// 바꾸는 요청을 접속 주소와 함께 남긴다. 원격 접속은 허용 목록에 등록한 기기의 주소로 들어오므로, 주소가
// 곧 기기다. 서버가 있는 기기에서 연 화면(SSH 터널 포함)은 주소를 가릴 수 없어 「서버」로만 남는다.
//
// 뜻이 정해진 일(로그인, 비밀번호 변경, 허용 목록 변경)은 처리하는 곳에서 이름을 붙여 남기고, 그 밖의
// 바꾸는 요청(POST·PUT·PATCH·DELETE)은 문지기가 메서드와 경로로 남긴다. 읽기만 하는 요청은 남기지 않는다.
const (
	accessLogKeep       = 5000
	accessLogPruneEvery = 200
	accessLogMaxDetail  = 300
	accessLogPageMax    = 200
	accessLogTimeout    = 5 * time.Second

	accessViaLocal  = "local"
	accessViaRemote = "remote"
	accessViaCLI    = "cli"
)

// accessLogStore 는 접속 기록을 남기고 읽는 데 필요한 저장소의 일부다.
type accessLogStore interface {
	AddAccessEvent(ctx context.Context, e db.AccessEvent) error
	ListAccessEvents(ctx context.Context, before int64, limit int, prefix string) ([]db.AccessEvent, error)
	PruneAccessEvents(ctx context.Context, keep int) error
}

type accessLog struct {
	store accessLogStore // 테스트에서 바꾼다. nil 이면 서버의 저장소를 쓴다
	added atomic.Int64
}

func (s *Server) accessLogStore() accessLogStore {
	if s.audit.store != nil {
		return s.audit.store
	}
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg
}

type cliRequestKey struct{}

// accessOrigin 은 요청이 어디서 왔는지 돌려준다.
func accessOrigin(r *http.Request) (addr, via string) {
	if r == nil {
		return "", accessViaLocal
	}
	if a, ok := remoteClient(r); ok && !a.IsLoopback() {
		return a.String(), accessViaRemote
	}
	if on, _ := r.Context().Value(cliRequestKey{}).(bool); on {
		return "", accessViaCLI
	}
	return "", accessViaLocal
}

// recordAccess 는 접속 기록 한 줄을 남긴다. 남기지 못해도 하던 일은 그대로 한다.
func (s *Server) recordAccess(r *http.Request, action, detail string, status int) {
	addr, via := accessOrigin(r)
	s.recordAccessFrom(addr, via, action, detail, status)
}

func (s *Server) recordAccessFrom(addr, via, action, detail string, status int) {
	store := s.accessLogStore()
	if store == nil {
		return
	}
	if utf8.RuneCountInString(detail) > accessLogMaxDetail {
		detail = string([]rune(detail)[:accessLogMaxDetail]) + "…"
	}
	ctx, cancel := context.WithTimeout(context.Background(), accessLogTimeout)
	defer cancel()
	if err := store.AddAccessEvent(ctx, db.AccessEvent{Addr: addr, Via: via, Action: action, Detail: detail, Status: status}); err != nil {
		log.Printf("[access-log] 접속 기록을 남기지 못했습니다: %v", err)
		return
	}
	if s.audit.added.Add(1)%accessLogPruneEvery == 0 {
		if err := store.PruneAccessEvents(ctx, accessLogKeep); err != nil {
			log.Printf("[access-log] 오래된 접속 기록을 지우지 못했습니다: %v", err)
		}
	}
}

// statusWriter 는 응답 코드를 기억한다. 흘려보내는 응답(SSE)이 끊기지 않게 Flush 를 넘긴다.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLogged 는 이 요청을 문지기가 남길지 정한다. 이름을 붙여 따로 남기는 것은 뺀다.
func accessLogged(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	p := r.URL.Path
	return !strings.HasPrefix(p, "/api/auth/") && !strings.HasPrefix(p, "/api/remote-access")
}

// logAccess 는 상태를 바꾸는 요청을 접속 기록에 남기는 문지기다. 주소 뒤의 물음표 부분은 남기지 않는다
// (token 이 실릴 수 있다).
func (s *Server) logAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !accessLogged(r) {
			next.ServeHTTP(w, r)
			return
		}
		sw, unset := &statusWriter{ResponseWriter: w}, http.StatusInternalServerError // 처리기가 panic 으로 끝나면 답이 나가지 않는다
		defer func() {
			status := sw.status
			if status == 0 {
				status = unset
			}
			s.recordAccess(r, "api", r.Method+" "+r.URL.Path, status)
		}()
		next.ServeHTTP(sw, r)
		unset = http.StatusOK
	})
}

// GET /api/access-log?before=<id>&limit=<n>&kind=<auth|access|api>
func (s *Server) accessLogList(w http.ResponseWriter, r *http.Request) {
	store := s.accessLogStore()
	if store == nil {
		writeErr(w, 503, "저장소를 쓸 수 없습니다")
		return
	}
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit < 1 || limit > accessLogPageMax {
		limit = 100
	}
	prefix := ""
	switch q.Get("kind") {
	case "auth":
		prefix = "auth."
	case "access":
		prefix = "access."
	case "api":
		prefix = "api"
	}
	// 한 줄 더 읽어 뒤에 더 있는지 본다.
	events, err := store.ListAccessEvents(r.Context(), before, limit+1, prefix)
	if err != nil {
		writeErr(w, 500, "접속 기록을 읽지 못했습니다: "+err.Error())
		return
	}
	more := len(events) > limit
	if more {
		events = events[:limit]
	}
	writeJSON(w, 200, map[string]any{"events": events, "more": more, "keep": accessLogKeep})
}
