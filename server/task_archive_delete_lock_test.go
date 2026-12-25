package server

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// Archive compaction takes the traffic write lock and then PostgreSQL's asset
// table lock; deleting a task with its traffic takes the table lock and then
// the traffic write lock. Run at the same time they must still both finish.
func TestArchiveCompactionAndTaskDeleteWithTrafficBothFinish(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	s.ctx = context.Background()
	pg := s.m.pg
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	archivedID := *finding.TaskID
	other, err := s.m.CreateTask("delete with traffic", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(otherID) })

	// One host of its own for each task: the archive then has traffic to compact
	// and the delete has traffic to remove.
	stamp := time.Now().UnixNano()
	var assetIDs []int64
	for i, taskID := range []int64{archivedID, otherID} {
		var id int64
		domain := fmt.Sprintf("lock-order-%d-%d.invalid", stamp, i)
		if err := pg.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('root_domain',$1,$1,ARRAY[$2]::bigint[]) RETURNING id`, domain, taskID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		assetIDs = append(assetIDs, id)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, assetIDs) })

	if err := s.m.SetTaskPaused(strconv.FormatInt(archivedID, 10), true); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.QueueTaskArchive(archivedID); err != nil {
		t.Fatal(err)
	}

	// Holding the archived task's row stops compaction where the race is: after
	// it staged the traffic deletion, before it asks for the table lock.
	hold, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	held := true
	release := func() {
		if held {
			held = false
			_ = hold.Rollback()
		}
	}
	defer release()
	var holdPID int
	if err := hold.QueryRow(`SELECT pg_backend_pid()`).Scan(&holdPID); err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR KEY SHARE`, archivedID); err != nil {
		t.Fatal(err)
	}

	archiveDone := make(chan error, 1)
	go func() { archiveDone <- s.runOneTaskArchiveJob() }()
	var archivePID int
	for deadline := time.Now().Add(20 * time.Second); archivePID == 0; time.Sleep(20 * time.Millisecond) {
		_ = pg.QueryRow(`SELECT pid FROM pg_stat_activity
WHERE $1 = ANY(pg_blocking_pids(pid)) AND query LIKE '%FOR UPDATE OF archive,task%' LIMIT 1`, holdPID).Scan(&archivePID)
		select {
		case err := <-archiveDone:
			t.Fatalf("the archive finished before reaching compaction: %v", err)
		default:
		}
		if archivePID == 0 && time.Now().After(deadline) {
			t.Fatal("the archive never reached compaction")
		}
	}

	deleteDone := make(chan error, 1)
	go func() {
		_, err := s.m.DeleteTask(other.ID, DeleteTaskOptions{DeleteTraffic: true})
		deleteDone <- err
	}()
	// Give the delete time to take the table lock and reach the traffic lock.
	// Seeing the same backend hold the lock twice means it is parked there.
	var parked, seen int
	for deadline := time.Now().Add(750 * time.Millisecond); time.Now().Before(deadline); time.Sleep(40 * time.Millisecond) {
		var pid int
		_ = pg.QueryRow(`SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
WHERE l.relation='assets'::regclass AND l.mode='ShareRowExclusiveLock' AND l.granted
  AND a.state='idle in transaction' LIMIT 1`).Scan(&pid)
		if pid != 0 && pid == parked {
			seen++
			if seen == 2 {
				break
			}
		} else {
			parked, seen = pid, 0
		}
	}
	release()

	var archiveErr, deleteErr error
	finished := func(wait time.Duration) bool {
		timeout := time.After(wait)
		for archiveDone != nil || deleteDone != nil {
			select {
			case archiveErr = <-archiveDone:
				archiveDone = nil
			case deleteErr = <-deleteDone:
				deleteDone = nil
			case <-timeout:
				return false
			}
		}
		return true
	}
	if !finished(10 * time.Second) {
		t.Errorf("archive compaction and the task delete are waiting on each other (archive running: %v, delete running: %v)",
			archiveDone != nil, deleteDone != nil)
		// Break the cycle so the fixture, and every other writer to assets, can go on.
		_, _ = pg.Exec(`SELECT pg_terminate_backend($1)`, archivePID)
		if !finished(20 * time.Second) {
			t.Fatal("still stuck after the archive's connection was closed")
		}
		return
	}
	if archiveErr != nil {
		t.Errorf("archive: %v", archiveErr)
	}
	if deleteErr != nil {
		t.Errorf("delete: %v", deleteErr)
	}
	if task, err := pg.GetTask(otherID); err != nil || task != nil {
		t.Errorf("the deleted task is still there: %v, %v", task != nil, err)
	}
}
