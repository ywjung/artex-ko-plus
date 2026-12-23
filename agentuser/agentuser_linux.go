package agentuser

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"
)

func supported() error {
	if os.Geteuid() != 0 {
		return errors.New("앱이 root 로 실행되지 않아 사용자를 바꿀 수 없습니다")
	}
	return nil
}

// As runs fn with the file rights of the agent user. The kernel keeps these rights per
// thread and drops the ones of root with them, so a link that leads out of the working
// folder is refused at the moment it is opened. Processes that fn starts are still
// root's; Command and the helpers switch those.
func As(fn func()) {
	if !Active() {
		fn()
		return
	}
	runtime.LockOSThread()
	gid, _ := unix.SetfsgidRetGid(current.gid)
	uid, _ := unix.SetfsuidRetUid(current.uid)
	defer func() {
		_, _ = unix.SetfsuidRetUid(uid)
		_, _ = unix.SetfsgidRetGid(gid)
		if now, _ := unix.SetfsuidRetUid(-1); now != uid {
			// Never give the thread back to the app with the wrong rights. Left locked,
			// it ends with this goroutine.
			log.Printf("[agent-user] 스레드의 권한을 되돌리지 못했습니다")
			return
		}
		runtime.UnlockOSThread()
	}()
	if now, _ := unix.SetfsuidRetUid(-1); now != current.uid {
		panic("agentuser: the file rights did not change")
	}
	fn()
}

// writable reports whether the agent user can write to path. Docker Desktop shows
// shared folders as owned by whoever looks, so the owner says nothing.
func writable(path string) (ok bool) {
	As(func() { ok = unix.Faccessat(unix.AT_FDCWD, path, unix.W_OK|unix.X_OK, unix.AT_EACCESS) == nil })
	return ok
}

// allowTraverse lets the agent user pass through dir without listing it.
func allowTraverse(dir string) {
	var ok bool
	As(func() { ok = unix.Faccessat(unix.AT_FDCWD, dir, unix.X_OK, unix.AT_EACCESS) == nil })
	if ok {
		return
	}
	st, err := os.Stat(dir)
	if err == nil {
		err = os.Chown(dir, -1, current.gid)
	}
	if err == nil {
		err = os.Chmod(dir, st.Mode().Perm()|0o010)
	}
	if err != nil {
		log.Printf("[agent-user] %s 폴더를 에이전트가 지나가게 하지 못했습니다: %v", dir, err)
	}
}

// hand gives path and what is in it to the agent user. It works through the opened data
// folder, which no link leads out of, so an agent that swaps a folder for a link
// meanwhile gains nothing.
func hand(path string) error {
	rel, err := filepath.Rel(current.data, path)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(current.data)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.MkdirAll(rel, 0o755); err != nil {
		return err
	}
	var paths []string
	err = fs.WalkDir(root.FS(), filepath.ToSlash(rel), func(p string, _ fs.DirEntry, err error) error {
		paths = append(paths, p)
		return err
	})
	if err != nil {
		return err
	}
	// The contents first: a folder that changed hands is not looked into again.
	for _, p := range slices.Backward(paths) {
		if err := root.Lchown(p, current.uid, current.gid); err != nil {
			return err
		}
	}
	return nil
}
