package session

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SignIn is someone signed in to a session someone is using (not session 0).
type SignIn struct {
	Session uint32
	// At is when they signed in: with Session, it tells this sign-in from
	// a later one in a session of the same number.
	At time.Time
}

// wtsInfo is WTSINFOW (wtsapi32.h).
type wtsInfo struct {
	State                   uint32
	SessionID               uint32
	IncomingBytes           uint32
	OutgoingBytes           uint32
	IncomingFrames          uint32
	OutgoingFrames          uint32
	IncomingCompressedBytes uint32
	OutgoingCompressedBytes uint32
	WinStationName          [32]uint16
	Domain                  [17]uint16
	UserName                [21]uint16
	ConnectTime             int64
	DisconnectTime          int64
	LastInputTime           int64
	LogonTime               int64
	CurrentTime             int64
}

const wtsSessionInfo = 24 // WTS_INFO_CLASS WTSSessionInfo

var procWTSQuerySessionInformation = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// SignIns lists the active sessions with when each was signed in to. A
// session whose sign-in time can't be read is left out (it's still being
// set up: the next look finds it).
func SignIns() ([]SignIn, error) {
	ids, err := ActiveSessions()
	if err != nil {
		return nil, err
	}
	var out []SignIn
	for _, id := range ids {
		var buf *wtsInfo
		var n uint32
		r, _, _ := procWTSQuerySessionInformation.Call(0, uintptr(id), wtsSessionInfo, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
		if r == 0 || buf == nil {
			continue
		}
		var logon int64
		if uintptr(n) >= unsafe.Sizeof(wtsInfo{}) {
			logon = buf.LogonTime
		}
		windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
		if logon <= 0 {
			continue
		}
		ft := windows.Filetime{LowDateTime: uint32(logon), HighDateTime: uint32(logon >> 32)}
		out = append(out, SignIn{Session: id, At: time.Unix(0, ft.Nanoseconds())})
	}
	return out, nil
}
