package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConnectLogsLeavesExistingConnectionsAlone(t *testing.T) {
	const want = `{"name":"실습 OpenSearch","username":"reader","password":"x","config":{"base_url":"https://practice-opensearch:9200"}}`
	for name, tc := range map[string]struct {
		have    string
		created bool
	}{
		"처음":     {`{"sources":[]}`, true},
		"다른 연결만": {`{"sources":[{"name":"회사 Splunk","config":{"base_url":"https://splunk.example:8089"}}]}`, true},
		"같은 주소":  {`{"sources":[{"name":"바꾼 이름","config":{"base_url":"https://practice-opensearch:9200/"}}]}`, false},
		"같은 이름":  {`{"sources":[{"name":"실습 OpenSearch","config":{"base_url":"https://other:9200"}}]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var posted string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					raw, _ := io.ReadAll(r.Body)
					posted = string(raw)
					w.WriteHeader(http.StatusCreated)
					return
				}
				_, _ = io.WriteString(w, tc.have)
			}))
			defer srv.Close()
			client := &cliClient{base: srv.URL, http: srv.Client()}
			message, err := client.connectLogs([]byte(want))
			if err != nil {
				t.Fatal(err)
			}
			if tc.created != (posted == want) || tc.created != strings.Contains(message, "등록했습니다") {
				t.Errorf("보낸 것 %q, 알림 %q", posted, message)
			}
		})
	}
	if _, err := (&cliClient{}).connectLogs([]byte("주소 https://…")); err == nil {
		t.Error("JSON 이 아니면 보내지 않아야 합니다")
	}
}
