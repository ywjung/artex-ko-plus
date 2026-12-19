package server

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
	"unicode/utf8"
)

// token 세대와 비밀번호 규칙.
//
// token 은 7일 동안 유효하고 서버는 발급한 token 을 따로 기억하지 않는다. 그래서 비밀번호를 바꾸거나
// "모든 기기에서 로그아웃"을 눌렀을 때 예전 token 을 끊을 수 있도록 세대 번호를 둔다. token 에는
// 발급할 때의 세대가 들어가고, 지금 세대와 다르면 받지 않는다. 세대는 settings 에 저장한다.
//
// 세대가 생기기 전에 발급된 token 에는 번호가 없다. 이것은 0세대로 보므로, 처음 세대를 올리기
// 전까지는 그대로 통한다.
const (
	authTokenGenKey     = "auth.token_generation"
	authPasswordMinLen  = 8
	authPasswordMaxSize = 72 // bcrypt 가 받는 최대 바이트 수
)

// settingStore 는 세대를 읽고 쓰는 데 필요한 저장소의 일부다.
type settingStore interface {
	GetSetting(key string) (string, bool, error)
	SetSetting(key, value string) error
}

type tokenGeneration struct {
	mu     sync.Mutex
	loaded bool
	gen    int64
	store  settingStore // 테스트에서 바꾼다. nil 이면 서버의 저장소를 쓴다
}

func (s *Server) tokenStore() settingStore {
	if s.tokenGen.store != nil {
		return s.tokenGen.store
	}
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg
}

// tokenGenerationNow 는 지금 세대를 돌려준다. 저장소에서 읽지 못하면 ok 가 false 다. 이때 0으로
// 넘어가면 끊었던 token 이 되살아나므로, 호출한 쪽은 token 을 받지 않아야 한다.
func (s *Server) tokenGenerationNow() (int64, bool) {
	s.tokenGen.mu.Lock()
	defer s.tokenGen.mu.Unlock()
	if s.tokenGen.loaded {
		return s.tokenGen.gen, true
	}
	store := s.tokenStore()
	if store == nil {
		// 저장소가 없으면 로그인도 비밀번호 변경도 못 하므로 세대가 오를 일이 없다.
		return 0, true
	}
	raw, ok, err := store.GetSetting(authTokenGenKey)
	if err != nil {
		return 0, false
	}
	var gen int64
	if ok && raw != "" {
		gen, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || gen < 0 {
			return 0, false
		}
	}
	s.tokenGen.gen, s.tokenGen.loaded = gen, true
	return gen, true
}

func (s *Server) issueToken() (string, error) {
	gen, ok := s.tokenGenerationNow()
	if !ok {
		return "", errors.New("token generation unavailable")
	}
	return signJWTVersion(s.jwtKey, gen)
}

// validToken 은 서명과 기한이 맞고 지금 세대에 발급된 token 인지 본다.
func (s *Server) validToken(tok string) bool {
	if tok == "" {
		return false
	}
	claims, ok := parseJWT(tok, s.jwtKey)
	if !ok || claims.Subject == cliTokenSubject {
		return false
	}
	gen, ok := s.tokenGenerationNow()
	return ok && claims.Ver == gen
}

// revokeTokens 는 세대를 올려 지금까지 발급된 token 을 모두 못 쓰게 한다.
func (s *Server) revokeTokens() error {
	if _, ok := s.tokenGenerationNow(); !ok {
		return errors.New("token generation unavailable")
	}
	s.tokenGen.mu.Lock()
	defer s.tokenGen.mu.Unlock()
	next := s.tokenGen.gen + 1
	if store := s.tokenStore(); store != nil {
		if err := store.SetSetting(authTokenGenKey, strconv.FormatInt(next, 10)); err != nil {
			return err
		}
	}
	s.tokenGen.gen, s.tokenGen.loaded = next, true
	return nil
}

// passwordPolicyError 는 새 비밀번호가 규칙에 맞지 않으면 사용자에게 보여 줄 문구를 돌려준다.
// 이미 설정된 비밀번호에는 적용하지 않는다. 짧은 비밀번호로도 로그인은 되고, 바꿀 때부터 지킨다.
func passwordPolicyError(password string) string {
	if utf8.RuneCountInString(password) < authPasswordMinLen {
		return fmt.Sprintf(authErrPasswordTooShortFmt, authPasswordMinLen)
	}
	if len(password) > authPasswordMaxSize {
		return fmt.Sprintf(authErrPasswordTooLongFmt, authPasswordMaxSize)
	}
	return ""
}
