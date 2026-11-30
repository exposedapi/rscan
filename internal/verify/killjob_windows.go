//go:build windows

package verify

import (
	"errors"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The "die together" job for the browser process tree.
//
// On Windows a child process does not die along with its parent: when the scan process is
// forcibly ended (the process killed, a test timing out, a crash), the whole tree of the
// headless browser it started stays behind in the background, holding on to several hundred MB
// of memory and to an entire temporary user directory -- this is exactly why nine sets of
// orphaned browsers piled up on a user's machine and the memory and the C: drive ran out
// together.
//
// A Job Object with the KILL_ON_JOB_CLOSE flag solves it: every process in the job is
// terminated when "the job handle is closed", and the job handle is held by this process of
// ours, so when we die (however we die) the system closes it on our behalf.
// Only the browser is put inside; rscan itself and the other child processes are left alone.
type killJob struct {
	h windows.Handle
}

func newKillJob() (*killJob, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	// BREAKAWAY_OK: a child process of the browser will not fail even if it is created with CREATE_BREAKAWAY_FROM_JOB (without this flag that kind of creation is refused).
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &killJob{h: h}, nil
}

// assignTree puts the browser's main process into the job.
//
// Only the main process goes in; the child processes it already has at this moment are not
// enumerated: a process's "parent process id" is only the id of the process that created it,
// that id is reused by the system once that process has died, and looking for "descendants" by
// parent process id can take a completely unrelated process (somebody else's program, another
// rscan) for a child and put it too into a job that "terminates when the job is closed" --
// that is killing the wrong thing, silently.
// Child processes newly born to the main process after it is in the job stay in the job
// automatically; the few child processes that already exist at the moment of startup (network,
// GPU and so on) are not in the job, but a child process of the browser exits of its own accord
// once the main process is gone (they tell whether the parent is still there from their channel
// to the main process), so having the main process terminated with the job is enough.
func (j *killJob) assignTree(pid int) error {
	return j.assign(uint32(pid))
}

func (j *killJob) assign(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.AssignProcessToJobObject(j.h, h)
}

// close closes the job handle: every process in the job is terminated with it.
func (j *killJob) close() {
	if j.h != 0 {
		windows.CloseHandle(j.h)
		j.h = 0
	}
}

var errNoKillJob = errors.New("job object creation failed")

// One job is shared by the whole process: several scans and several generations of browser all
// go into the same one.
var procKillJob struct {
	once sync.Once
	job  *killJob
}

// bindToKillJob makes the browser process tree die along with this process. A failure does not
// affect the scan (it only loses this backstop layer).
func bindToKillJob(pid int) error {
	procKillJob.once.Do(func() {
		if j, err := newKillJob(); err == nil {
			procKillJob.job = j
		}
	})
	if procKillJob.job == nil {
		return errNoKillJob
	}
	return procKillJob.job.assignTree(pid)
}
