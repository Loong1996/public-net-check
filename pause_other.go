//go:build !windows

package main

// 非 Windows 平台不做自动暂停：终端模式通常从已有 shell 启动，
// 双击运行则由 .command 启动脚本负责保持窗口。
func shouldAutoPause() bool { return false }
