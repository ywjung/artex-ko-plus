package db

import (
	"slices"
	"testing"
)

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The hosts of a task are those of its assets and of its scope, not those of other tasks.
func TestTargetHosts(t *testing.T) {
	d, as, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	var tasks [2]int64
	for i := range tasks {
		task, err := d.CreateTask("target hosts", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks[i] = task.ID
		t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, true) })
	}
	add := func(task int64, kind, column, value string) (id int64) {
		t.Helper()
		if err := d.QueryRow(`INSERT INTO assets(type,`+column+`,task_ids) VALUES($1,$2,ARRAY[$3::bigint]) RETURNING id`, kind, value, task).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	add(tasks[0], "subdomain", "domain", "Own.target-hosts.test")
	add(tasks[0], "ip", "ip", "192.0.2.77")
	add(tasks[0], "service", "url", "https://Site.target-hosts.test:8443/a?b")
	other := add(tasks[1], "subdomain", "domain", "other.target-hosts.test")
	for kind, value := range map[string]string{"root_domain": "scope-hosts.test", "subdomain": "one.sub-hosts.test", "cidr": "198.51.100.0/28", "ip": "203.0.113.9"} {
		if _, err := as.AddAgentScope(tasks[0], kind, value, "", "manual"); err != nil {
			t.Fatal(kind, err)
		}
	}
	in := []string{"own.target-hosts.test", "192.0.2.77", "site.target-hosts.test", "scope-hosts.test", "a.b.scope-hosts.test", "one.sub-hosts.test", "198.51.100.15", "203.0.113.9"}
	out := []string{"other.target-hosts.test", "target-hosts.test", "notscope-hosts.test", "two.sub-hosts.test", "198.51.100.16", "203.0.113.90", "192.0.2.7", "8443", "curl", ""}
	got, err := as.TargetHosts(tasks[0], nil, append(slices.Clone(in), out...))
	slices.Sort(got)
	slices.Sort(in)
	if err != nil || !slices.Equal(got, in) {
		t.Errorf("대상 %q, want %q (%v)", got, in, err)
	}
	// A finding outlives its task and still names its assets.
	if got, err := as.TargetHosts(0, []int64{other}, append(in, out...)); err != nil || !slices.Equal(got, []string{"other.target-hosts.test"}) {
		t.Errorf("자산으로 찾은 대상 %q (%v)", got, err)
	}
	if got, err := as.TargetHosts(tasks[0], nil, nil); err != nil || len(got) != 0 {
		t.Errorf("이름 없이 찾은 대상 %q (%v)", got, err)
	}
}
