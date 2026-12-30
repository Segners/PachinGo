//go:build windows

package helper

import "os/exec"

func detachProcess(_ *exec.Cmd) {}
