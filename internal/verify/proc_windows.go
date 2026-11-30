//go:build windows

package verify

import "golang.org/x/sys/windows"

// stillActive is the sentinel value GetExitCodeProcess gives for a process that "has not exited yet".
const stillActive = 259

// pidAlive judges whether the process for a process id is still alive.
func pidAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		// Cannot open: the most common reason is that the process id no longer exists (ERROR_INVALID_PARAMETER).
		// Insufficient permission (ERROR_ACCESS_DENIED) means it is still there, just not ours.
		return err == windows.ERROR_ACCESS_DENIED
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	return code == stillActive
}
