//go:build windows

package verify

import "golang.org/x/sys/windows"

// stillActive 是 GetExitCodeProcess 对"还没退出"的进程给的哨兵值。
const stillActive = 259

// pidAlive 判断一个进程号对应的进程是否还活着。
func pidAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		// 打不开: 进程号已不存在 (ERROR_INVALID_PARAMETER) 是最常见的原因。
		// 权限不足 (ERROR_ACCESS_DENIED) 说明它还在, 只是不属于我们。
		return err == windows.ERROR_ACCESS_DENIED
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	return code == stillActive
}
