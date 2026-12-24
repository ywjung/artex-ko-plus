package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The accounts of the target a task signs in with (db/task_accounts.go). Their secrets
// come in here, are sealed, and go out to the agents' commands only: no answer has them.

const taskAccountUse = "task-account/v1"

type taskAccountSecret struct {
	Password string `json:"password,omitempty"`
	TOTP     []byte `json:"totp,omitempty"`
}

// taskAccountReq is an account as a person writes it. A secret left out stays as it is,
// and an empty one is taken away.
type taskAccountReq struct {
	Label    string  `json:"label"`
	LoginURL string  `json:"login_url"`
	Username string  `json:"username"`
	Note     string  `json:"note"`
	Password *string `json:"password"`
	TOTP     *string `json:"totp"`
}

var errTaskAccountPassword = errors.New("비밀번호는 줄바꿈 없이 500자까지 넣을 수 있습니다")

func (s *Server) buildTaskAccount(in taskAccountReq, secret taskAccountSecret) (*db.TaskAccount, error) {
	if in.Password != nil {
		if utf8.RuneCountInString(*in.Password) > 500 || strings.ContainsAny(*in.Password, "\x00\r\n") {
			return nil, errTaskAccountPassword
		}
		secret.Password = *in.Password
	}
	if in.TOTP != nil {
		secret.TOTP = nil
		if strings.TrimSpace(*in.TOTP) != "" {
			key, err := agent.ParseTOTPSecret(*in.TOTP)
			if err != nil {
				return nil, err
			}
			secret.TOTP = key
		}
	}
	a := &db.TaskAccount{Label: in.Label, LoginURL: in.LoginURL, Username: in.Username, Note: in.Note,
		HasPassword: secret.Password != "", HasTOTP: len(secret.TOTP) > 0}
	if err := db.NormalizeTaskAccount(a); err != nil {
		return nil, err
	}
	if !a.HasPassword && !a.HasTOTP {
		return a, nil
	}
	var err error
	a.Sealed, err = s.sealSecret(taskAccountUse, secret)
	return a, err
}

func (s *Server) newTaskAccounts(in []taskAccountReq) ([]*db.TaskAccount, error) {
	if len(in) > db.MaxTaskAccounts {
		return nil, db.ErrTaskAccountLimit
	}
	var out []*db.TaskAccount
	for _, one := range in {
		a, err := s.buildTaskAccount(one, taskAccountSecret{})
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Server) taskAccountSecret(a *db.TaskAccount) (taskAccountSecret, error) {
	var secret taskAccountSecret
	if len(a.Sealed) == 0 {
		return secret, nil
	}
	err := s.openSecret(taskAccountUse, a.Sealed, &secret)
	return secret, err
}

// taskTestAccounts are the accounts a task's agents may use now. One whose secret cannot
// be read, such as after the app's key changed, is left out: the screen says so.
func (s *Server) taskTestAccounts(taskID string) []agent.TestAccount {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	rows, err := s.m.pg.ListTaskAccounts(context.Background(), id)
	if err != nil {
		log.Printf("[task] 작업 #%s 시험 계정을 읽지 못했습니다: %v", taskID, err)
		return nil
	}
	var out []agent.TestAccount
	for _, a := range rows {
		secret, err := s.taskAccountSecret(a)
		if err != nil {
			log.Printf("[task] 작업 #%s 시험 계정 %d을(를) 쓰지 못합니다: %v", taskID, a.ID, err)
			continue
		}
		out = append(out, agent.TestAccount{ID: a.ID, Label: a.Label, LoginURL: a.LoginURL, Username: a.Username,
			Note: a.Note, Password: secret.Password, TOTP: secret.TOTP})
	}
	return out
}

func taskAccountError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTaskAccountNotFound):
		writeErr(w, 404, err.Error())
	case errors.Is(err, db.ErrTaskAccount), errors.Is(err, db.ErrTaskAccountURL), errors.Is(err, db.ErrTaskAccountLimit),
		errors.Is(err, errTaskAccountPassword), errors.Is(err, agent.ErrTOTPSecret):
		writeErr(w, 400, err.Error())
	default:
		log.Printf("[task] 시험 계정 처리 실패: %v", err)
		writeErr(w, 500, "시험 계정을 처리하지 못했습니다")
	}
}

type taskAccountDTO struct {
	*db.TaskAccount
	Unreadable       bool `json:"unreadable"`        // its secret has to be given again
	PasswordUnhidden bool `json:"password_unhidden"` // agent.HidesPassword
}

func (s *Server) taskAccountDTO(a *db.TaskAccount) taskAccountDTO {
	secret, err := s.taskAccountSecret(a)
	return taskAccountDTO{a, err != nil, secret.Password != "" && !agent.HidesPassword(secret.Password)}
}

func (s *Server) listTaskAccounts(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskOfAccounts(w, r)
	if !ok {
		return
	}
	rows, err := s.m.pg.ListTaskAccounts(r.Context(), id)
	if err != nil {
		taskAccountError(w, err)
		return
	}
	out := make([]taskAccountDTO, 0, len(rows))
	for _, a := range rows {
		out = append(out, s.taskAccountDTO(a))
	}
	writeJSON(w, 200, map[string]any{"accounts": out})
}

func (s *Server) taskOfAccounts(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "작업을 찾을 수 없습니다")
		return 0, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 404, "작업을 찾을 수 없습니다")
		return 0, false
	}
	return id, true
}

func readTaskAccount(w http.ResponseWriter, r *http.Request) (taskAccountReq, bool) {
	var in taskAccountReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON")
		return in, false
	}
	return in, true
}

func (s *Server) addTaskAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskOfAccounts(w, r)
	if !ok {
		return
	}
	in, ok := readTaskAccount(w, r)
	if !ok {
		return
	}
	a, err := s.buildTaskAccount(in, taskAccountSecret{})
	if err == nil {
		err = s.m.pg.AddTaskAccount(r.Context(), id, a)
	}
	if err != nil {
		taskAccountError(w, err)
		return
	}
	writeJSON(w, 201, s.taskAccountDTO(a))
}

func (s *Server) editTaskAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskOfAccounts(w, r)
	if !ok {
		return
	}
	accountID, ok := pathInt(r, "accountID")
	if !ok {
		taskAccountError(w, db.ErrTaskAccountNotFound)
		return
	}
	in, ok := readTaskAccount(w, r)
	if !ok {
		return
	}
	old, err := s.m.pg.TaskAccount(r.Context(), id, accountID)
	if err != nil {
		taskAccountError(w, err)
		return
	}
	secret, err := s.taskAccountSecret(old)
	if err != nil && (old.HasPassword && in.Password == nil || old.HasTOTP && in.TOTP == nil) {
		// What is left out would stay as it is, and that cannot be read.
		writeErr(w, 409, "저장된 비밀번호를 읽지 못했습니다. 비밀번호와 2단계 인증 키를 모두 다시 넣어 주세요")
		return
	}
	a, err := s.buildTaskAccount(in, secret)
	if err == nil {
		a.ID = accountID
		err = s.m.pg.UpdateTaskAccount(r.Context(), id, a)
	}
	if err != nil {
		taskAccountError(w, err)
		return
	}
	writeJSON(w, 200, s.taskAccountDTO(a))
}

func (s *Server) deleteTaskAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskOfAccounts(w, r)
	if !ok {
		return
	}
	accountID, ok := pathInt(r, "accountID")
	if !ok {
		taskAccountError(w, db.ErrTaskAccountNotFound)
		return
	}
	if err := s.m.pg.DeleteTaskAccount(r.Context(), id, accountID); err != nil {
		taskAccountError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
