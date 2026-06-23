//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// shouldAutoPause 在 Windows 上判断本进程是否独占当前控制台。
// 若控制台只有本进程（典型的「双击 exe」场景），程序退出后窗口会立即
// 关闭，因此返回 true 以触发「按回车退出」，避免结果一闪而过。
func shouldAutoPause() bool {
	dll := syscall.NewLazyDLL("kernel32.dll")
	proc := dll.NewProc("GetConsoleProcessList")
	pids := make([]uint32, 8)
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return n <= 1
}
