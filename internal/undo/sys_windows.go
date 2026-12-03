package undo

// Windows: Volume Shadow Copies, made and deleted through Windows' own
// backup API (vssapi.dll's IVssBackupComponents, the way backup programs do
// it), never by running vssadmin or wmic. The shadow storage limit is read
// and raised through the system provider's management interface
// (IVssDifferentialSoftwareSnapshotMgmt). All of it is plain COM, called
// through each interface's method table.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
)

var (
	vssapi                         = windows.NewLazySystemDLL("vssapi.dll")
	procCreateVssBackupComponents  = vssapi.NewProc("CreateVssBackupComponentsInternal")
	procVssFreeSnapshotProperties  = vssapi.NewProc("VssFreeSnapshotPropertiesInternal")
	ole32                          = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateInstance           = ole32.NewProc("CoCreateInstance")
	procCoInitializeSecurity       = ole32.NewProc("CoInitializeSecurity")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procReOpenFile                 = kernel32.NewProc("ReOpenFile")
	clsidVssSnapshotMgmt           = windows.GUID{Data1: 0x0B5A2C52, Data2: 0x3EB9, Data3: 0x470a, Data4: [8]byte{0x96, 0xE2, 0x6C, 0x6D, 0x45, 0x70, 0xE4, 0x0F}}
	iidVssSnapshotMgmt             = windows.GUID{Data1: 0xFA7DF749, Data2: 0x66E7, Data3: 0x4986, Data4: [8]byte{0xA2, 0x7F, 0xE2, 0xF0, 0x4A, 0xE5, 0x37, 0x72}}
	iidVssDifferentialSoftwareMgmt = windows.GUID{Data1: 0x214A0F28, Data2: 0xB737, Data3: 0x4026, Data4: [8]byte{0xB8, 0x47, 0x4F, 0x9E, 0x37, 0xD7, 0x95, 0x29}}
	vssSoftwareProvider            = windows.GUID{Data1: 0xb5946137, Data2: 0x7b9f, Data3: 0x4925, Data4: [8]byte{0xaf, 0x80, 0x51, 0xab, 0xd6, 0x0b, 0x20, 0xd5}}
)

// IVssBackupComponents' methods (after IUnknown's three), in vsbackup.h's order.
const (
	bcInitializeForBackup   = 5
	bcSetBackupState        = 6
	bcSetContext            = 35
	bcStartSnapshotSet      = 36
	bcAddToSnapshotSet      = 37
	bcDoSnapshotSet         = 38
	bcDeleteSnapshots       = 39
	bcGetSnapshotProperties = 42
	bcQuery                 = 43
	bcIsVolumeSupported     = 44

	asyncWait        = 4
	asyncQueryStatus = 5
	enumNext         = 3

	mgmtGetProviderMgmtInterface = 3

	diffAddDiffArea               = 3
	diffChangeDiffAreaMaximumSize = 4
	diffQueryDiffAreasForVolume   = 6

	comRelease = 2
)

const (
	vssCtxClientAccessible = 0x1d // persistent, client-accessible, no writers: what System Restore uses
	vssCtxAll              = 0xffffffff
	vssObjectNone          = 1
	vssObjectSnapshot      = 3
	vssBtCopy              = 5 // VSS_BT_COPY: a backup that doesn't touch anyone's backup history
	vssAsyncFinished       = 0x0004230A
	vssMgmtDiffArea        = 3
	vssAssocNoMaxSpace     = -1
	sizeSnapshotProp       = 128
	sizeObjectProp         = 136
	sizeMgmtObjectProp     = 48
)

type comObj struct{ vtbl *[64]uintptr }

//go:uintptrescapes
func (o *comObj) call(method int, args ...uintptr) (uintptr, error) {
	all := append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)
	hr, _, _ := syscall.SyscallN(o.vtbl[method], all...)
	if int32(hr) < 0 {
		return hr, hresult(hr)
	}
	return hr, nil
}

func (o *comObj) release() {
	if o != nil {
		syscall.SyscallN(o.vtbl[comRelease], uintptr(unsafe.Pointer(o)))
	}
}

type hresult uintptr

func (h hresult) Error() string {
	switch uint32(h) {
	case 0x80042308:
		return "Windows has no such copy (VSS_E_OBJECT_NOT_FOUND)"
	case 0x8004230C:
		return "this disk can't have shadow copies (VSS_E_VOLUME_NOT_SUPPORTED)"
	case 0x80042317:
		return "this disk has as many shadow copies as Windows allows (VSS_E_MAXIMUM_NUMBER_OF_SNAPSHOTS_REACHED)"
	case 0x8004231F:
		return "not enough room for the copy's storage (VSS_E_INSUFFICIENT_STORAGE)"
	case 0x80042316:
		return "another shadow copy is being made right now (VSS_E_SNAPSHOT_SET_IN_PROGRESS)"
	case 0x80042302:
		return "the Volume Shadow Copy service had an error (VSS_E_UNEXPECTED); see the Application event log"
	case 0x80070005:
		return "access denied (run as administrator)"
	case 0x80070422:
		return "the Volume Shadow Copy service is disabled"
	}
	return fmt.Sprintf("Volume Shadow Copy error 0x%08X", uint32(h))
}

var secOnce sync.Once

// withCOM runs f on a thread of its own with COM set up for it.
func withCOM(f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil {
			errc <- fmt.Errorf("COM: %w", err)
			return
		}
		defer windows.CoUninitialize()
		secOnce.Do(func() {
			// What VSS asks of programs that make copies: calls to it encrypted,
			// and it may only identify (not act as) this program. Fails
			// harmlessly if COM security was already set in this process.
			procCoInitializeSecurity.Call(0, ^uintptr(0), 0, 0, 6 /* PKT_PRIVACY */, 2 /* IDENTIFY */, 0, 0 /* EOAC_NONE */, 0)
		})
		errc <- f()
	}()
	return <-errc
}

func backupComponents(ctx uint32) (*comObj, error) {
	if err := procCreateVssBackupComponents.Find(); err != nil {
		return nil, fmt.Errorf("no Volume Shadow Copy on this system: %w", err)
	}
	var bc *comObj
	hr, _, _ := procCreateVssBackupComponents.Call(uintptr(unsafe.Pointer(&bc)))
	if int32(hr) < 0 {
		return nil, hresult(hr)
	}
	if _, err := bc.call(bcInitializeForBackup, 0); err != nil {
		bc.release()
		return nil, err
	}
	if _, err := bc.call(bcSetContext, uintptr(ctx)); err != nil {
		bc.release()
		return nil, err
	}
	return bc, nil
}

func waitAsync(a *comObj, d time.Duration) error {
	defer a.release()
	a.call(asyncWait, uintptr(d.Milliseconds()))
	var hr int32
	if _, err := a.call(asyncQueryStatus, uintptr(unsafe.Pointer(&hr)), 0); err != nil {
		return err
	}
	if hr < 0 {
		return hresult(uint32(hr))
	}
	if uint32(hr) != vssAsyncFinished {
		return errors.New("Windows didn't finish the copy in time")
	}
	return nil
}

type sysWindows struct{}

// Sys is this system's copies.
func Sys() System { return sysWindows{} }

func (sysWindows) Supported() error {
	if err := procCreateVssBackupComponents.Find(); err != nil {
		return ErrUnsupported
	}
	return nil
}

func (sysWindows) VolumeOf(path string) (string, error) {
	mp, err := mountPoint(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 64)
	p, _ := windows.UTF16PtrFromString(mp)
	if err := windows.GetVolumeNameForVolumeMountPoint(p, &buf[0], uint32(len(buf))); err != nil {
		return "", fmt.Errorf("the disk of %s: %w", path, err)
	}
	return windows.UTF16ToString(buf), nil
}

// mountPoint is where the volume holding path is mounted ("C:\").
func mountPoint(path string) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	if err := windows.GetVolumePathName(p, &buf[0], uint32(len(buf))); err != nil {
		return "", fmt.Errorf("the disk of %s: %w", path, err)
	}
	return windows.UTF16ToString(buf), nil
}

func (s sysWindows) Create(volume string) (Copy, error) {
	var c Copy
	err := withCOM(func() error {
		bc, err := backupComponents(vssCtxClientAccessible)
		if err != nil {
			return err
		}
		defer bc.release()
		// A copy that changes nobody's backup history.
		bc.call(bcSetBackupState, 0, 0, vssBtCopy, 0)
		vol, _ := windows.UTF16PtrFromString(volume)
		var ok int32
		if _, err := bc.call(bcIsVolumeSupported, append(guidArg(&windows.GUID{}), uintptr(unsafe.Pointer(vol)), uintptr(unsafe.Pointer(&ok)))...); err == nil && ok == 0 {
			return hresult(0x8004230C)
		}
		var set, id windows.GUID
		if _, err := bc.call(bcStartSnapshotSet, uintptr(unsafe.Pointer(&set))); err != nil {
			return err
		}
		args := []uintptr{uintptr(unsafe.Pointer(vol))}
		args = append(args, guidArg(&windows.GUID{})...) // the system's own provider
		args = append(args, uintptr(unsafe.Pointer(&id)))
		if _, err := bc.call(bcAddToSnapshotSet, args...); err != nil {
			return err
		}
		var async *comObj
		if _, err := bc.call(bcDoSnapshotSet, uintptr(unsafe.Pointer(&async))); err != nil {
			return err
		}
		if err := waitAsync(async, 5*time.Minute); err != nil {
			return err
		}
		prop := make([]byte, sizeSnapshotProp)
		if _, err := bc.call(bcGetSnapshotProperties, append(guidArg(&id), uintptr(unsafe.Pointer(&prop[0])))...); err != nil {
			// Made, but unread: still ABA's.
			c = Copy{ID: id.String(), Volume: volume, Created: time.Now(), Ours: true, Kind: "ABA"}
			return nil
		}
		c = snapshotProp(prop)
		procVssFreeSnapshotProperties.Call(uintptr(unsafe.Pointer(&prop[0])))
		c.Ours, c.Kind = true, "ABA"
		if c.ID != id.String() {
			c.ID = id.String()
		}
		return nil
	})
	return c, err
}

// snapshotProp reads a VSS_SNAPSHOT_PROP.
func snapshotProp(b []byte) Copy {
	id := *(*windows.GUID)(unsafe.Pointer(&b[0]))
	str := func(off int) string {
		p := *(**uint16)(unsafe.Pointer(&b[off]))
		if p == nil {
			return ""
		}
		return windows.UTF16PtrToString(p)
	}
	ts := int64(binary.LittleEndian.Uint64(b[112:]))
	c := Copy{ID: id.String(), Device: str(40), Volume: str(48), Kind: "Windows (System Restore or another program)"}
	if ts != 0 {
		c.Created = time.Unix(0, (ts-116444736000000000)*100)
	}
	return c
}

func (sysWindows) List(volume string) ([]Copy, error) {
	var out []Copy
	all, err := listAll()
	for _, c := range all {
		if strings.EqualFold(c.Volume, volume) {
			out = append(out, c)
		}
	}
	return out, err
}

// ShadowDrives is every shadow copy on this PC (anyone's, not only ABA's),
// by its device name in lower case (harddiskvolumeshadowcopy3), and the
// disk it's a copy of ("C:").
func ShadowDrives() (map[string]string, error) {
	all, err := listAll()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, c := range all {
		dev := strings.ToLower(c.Device)
		if i := strings.LastIndex(dev, `\`); i >= 0 {
			dev = dev[i+1:]
		}
		if d := DiskName(c.Volume); len(d) == 2 && d[1] == ':' && dev != "" {
			out[dev] = d
		}
	}
	return out, nil
}

// listAll is every shadow copy on this PC that has a device.
func listAll() ([]Copy, error) {
	var out []Copy
	err := withCOM(func() error {
		bc, err := backupComponents(vssCtxAll)
		if err != nil {
			return err
		}
		defer bc.release()
		var enum *comObj
		args := guidArg(&windows.GUID{})
		args = append(args, vssObjectNone, vssObjectSnapshot, uintptr(unsafe.Pointer(&enum)))
		hr, err := bc.call(bcQuery, args...)
		if err != nil {
			return err
		}
		if hr == 1 || enum == nil { // S_FALSE: none
			return nil
		}
		defer enum.release()
		for {
			prop := make([]byte, sizeObjectProp)
			var got uint32
			hr, err := enum.call(enumNext, 1, uintptr(unsafe.Pointer(&prop[0])), uintptr(unsafe.Pointer(&got)))
			if err != nil {
				return err
			}
			if got == 0 || hr == 1 && got == 0 {
				return nil
			}
			c := snapshotProp(prop[8:])
			procVssFreeSnapshotProperties.Call(uintptr(unsafe.Pointer(&prop[8])))
			if c.Device != "" {
				out = append(out, c)
			}
		}
	})
	return out, err
}

func (sysWindows) Delete(c Copy) error {
	id, err := windows.GUIDFromString(c.ID)
	if err != nil {
		return fmt.Errorf("not a copy's ID: %q", c.ID)
	}
	return withCOM(func() error {
		bc, err := backupComponents(vssCtxAll)
		if err != nil {
			return err
		}
		defer bc.release()
		var deleted int32
		var notDeleted windows.GUID
		args := guidArg(&id)
		args = append(args, vssObjectSnapshot, 1, uintptr(unsafe.Pointer(&deleted)), uintptr(unsafe.Pointer(&notDeleted)))
		if _, err := bc.call(bcDeleteSnapshots, args...); err != nil {
			if errors.Is(err, hresult(0x80042308)) {
				return nil // already gone
			}
			return err
		}
		return nil
	})
}

// Gone looks for the copy's device, which doesn't wake the Volume Shadow
// Copy service: cheap enough to do every minute.
func (sysWindows) Gone(c Copy) bool {
	if c.Device == "" {
		return false
	}
	p, err := windows.UTF16PtrFromString(c.Device + `\`)
	if err != nil {
		return false
	}
	_, err = windows.GetFileAttributes(p)
	// A deleted copy's device answers "not ready" for a while, then
	// "not found". (Vanished asks the shadow copy service before it alarms.)
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_INVALID_NAME) || errors.Is(err, windows.ERROR_BAD_PATHNAME) ||
		errors.Is(err, windows.ERROR_NOT_READY)
}

type winReader struct {
	c      Copy
	mounts map[string]string // volume -> its mount point ("C:\")
}

func (s sysWindows) Open(c Copy) (Reader, error) {
	if c.Device == "" {
		return nil, errors.New("Windows didn't say where this copy is")
	}
	if s.Gone(c) {
		return nil, errors.New("this copy no longer exists")
	}
	return &winReader{c: c, mounts: map[string]string{}}, nil
}

func (r *winReader) Path(live string) string {
	mp, err := mountPoint(live)
	if err != nil {
		return ""
	}
	if v, err := (sysWindows{}).VolumeOf(live); err != nil || !strings.EqualFold(v, r.c.Volume) {
		return ""
	}
	live = filepath.Clean(live)
	if len(live) < len(mp) && !strings.EqualFold(live+`\`, mp) || len(live) >= len(mp) && !strings.EqualFold(live[:len(mp)], mp) {
		return ""
	}
	rel := ""
	if len(live) > len(mp) {
		rel = live[len(mp):]
	}
	return r.c.Device + `\` + rel
}

func (r *winReader) Close() error { return nil }

func (sysWindows) Space(volume string) (Space, error) {
	var sp Space
	p, _ := windows.UTF16PtrFromString(volume)
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return sp, err
	}
	sp.Total, sp.Free = int64(total), int64(free)
	err := withCOM(func() error {
		diff, err := diffMgmt()
		if err != nil {
			return err
		}
		defer diff.release()
		used, max, found, err := diffArea(diff, volume)
		if err != nil {
			return err
		}
		sp.Known = true
		if found {
			sp.Used, sp.Max = used, max
		}
		return nil
	})
	return sp, err
}

func diffMgmt() (*comObj, error) {
	var mgmt *comObj
	hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidVssSnapshotMgmt)), 0, 0x17, /* CLSCTX_ALL */
		uintptr(unsafe.Pointer(&iidVssSnapshotMgmt)), uintptr(unsafe.Pointer(&mgmt)))
	if int32(hr) < 0 {
		return nil, hresult(hr)
	}
	defer mgmt.release()
	var diff *comObj
	args := guidArg(&vssSoftwareProvider)
	args = append(args, uintptr(unsafe.Pointer(&iidVssDifferentialSoftwareMgmt)), uintptr(unsafe.Pointer(&diff)))
	if _, err := mgmt.call(mgmtGetProviderMgmtInterface, args...); err != nil {
		return nil, err
	}
	return diff, nil
}

// diffArea is the shadow storage of volume: what it holds and its maximum.
func diffArea(diff *comObj, volume string) (used, max int64, found bool, err error) {
	vol, _ := windows.UTF16PtrFromString(volume)
	var enum *comObj
	hr, err := diff.call(diffQueryDiffAreasForVolume, uintptr(unsafe.Pointer(vol)), uintptr(unsafe.Pointer(&enum)))
	if err != nil {
		return 0, 0, false, err
	}
	if hr == 1 || enum == nil {
		return 0, 0, false, nil
	}
	defer enum.release()
	for {
		prop := make([]byte, sizeMgmtObjectProp)
		var got uint32
		if _, err := enum.call(enumNext, 1, uintptr(unsafe.Pointer(&prop[0])), uintptr(unsafe.Pointer(&got))); err != nil || got == 0 {
			return used, max, found, err
		}
		if binary.LittleEndian.Uint32(prop[0:]) == vssMgmtDiffArea {
			for _, off := range []int{8, 16} {
				if p := *(*unsafe.Pointer)(unsafe.Pointer(&prop[off])); p != nil {
					windows.CoTaskMemFree(p)
				}
			}
			m := int64(binary.LittleEndian.Uint64(prop[24:]))
			u := int64(binary.LittleEndian.Uint64(prop[40:]))
			if !found {
				used, max, found = u, m, true
			} else {
				used += u
			}
		}
	}
}

// Resize sets the volume's shadow storage maximum (there must be one:
// Windows makes it at the first copy; programs can't on client Windows).
func (sysWindows) Resize(volume string, max int64) error {
	return withCOM(func() error {
		diff, err := diffMgmt()
		if err != nil {
			return err
		}
		defer diff.release()
		vol, _ := windows.UTF16PtrFromString(volume)
		_, err = diff.call(diffChangeDiffAreaMaximumSize, uintptr(unsafe.Pointer(vol)), uintptr(unsafe.Pointer(vol)), uintptr(max))
		return err
	})
}

// ServiceProblem: the Volume Shadow Copy service can't run ("" if it can).
func ServiceProblem() string {
	m, err := mgr.Connect()
	if err != nil {
		return ""
	}
	defer m.Disconnect()
	sv, err := m.OpenService("VSS")
	if err != nil {
		return "Windows' Volume Shadow Copy service is missing"
	}
	defer sv.Close()
	c, err := sv.Config()
	if err == nil && c.StartType == mgr.StartDisabled {
		return "Windows' Volume Shadow Copy service is disabled (Services, \"Volume Shadow Copy\": set it to Manual)"
	}
	return ""
}

// DiskName is how people know a disk ("C:").
func DiskName(volume string) string {
	p, err := windows.UTF16PtrFromString(volume)
	if err != nil {
		return volume
	}
	buf := make([]uint16, 512)
	var n uint32
	if windows.GetVolumePathNamesForVolumeName(p, &buf[0], uint32(len(buf)), &n) != nil {
		return volume
	}
	if name := windows.UTF16ToString(buf); name != "" {
		return strings.TrimSuffix(name, `\`)
	}
	return volume
}

// Evicted: see System.Evicted.
func (sysWindows) Evicted(since time.Time) bool {
	q := fmt.Sprintf("*[System[Provider[@Name='volsnap'] and (EventID=25 or EventID=33 or EventID=35 or EventID=36) and TimeCreated[@SystemTime>='%s']]]",
		since.UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000Z"))
	if n, err := evtlog.Count("System", q, 1); err == nil && n > 0 {
		return true
	}
	// A feature update installs Windows anew (its InstallDate moves) and
	// drops every shadow copy.
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	if d, _, err := k.GetIntegerValue("InstallDate"); err == nil && int64(d) >= since.Unix()-60 {
		return true
	}
	return false
}
