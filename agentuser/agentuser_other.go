//go:build !linux

package agentuser

import "errors"

func supported() error { return errors.New("Linux 에서만 사용자를 나눌 수 있습니다") }

// As runs fn.
func As(fn func()) { fn() }

func writable(string) bool { return true }

func allowTraverse(string) {}

func hand(string) error { return nil }

func sweep() {}

func ticks() uint64 { return 0 }
