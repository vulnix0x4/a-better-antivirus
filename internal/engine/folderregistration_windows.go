package engine

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

const (
	arkeClass = "{8F3B6C21-4E7A-4D2B-9C5E-A1D04F7E3340}"
	// Official Windows x64 executable, not the installer.
	arke152 = "76e37c4e9deba407470cc51fe8dad23609e622340f9c1f2379cfb150fdb2aa03"
)

// IsVerifiedFolderRegistration distinguishes a COM registration from a
// command. The registry watcher must also call it before removing a value:
// HandleAccess receives the event after the watcher has acted.
func (e *Engine) IsVerifiedFolderRegistration(oa *detect.Access) bool {
	if !arkeDelegateWrite(oa) {
		return false
	}
	sid, err := procinfo.UserID(oa.PID)
	if err != nil || sid != oa.UserID {
		return false
	}
	level, err := procinfo.IntegrityLevel(oa.PID)
	if err != nil || level != procinfo.IntegrityMedium {
		return false
	}
	profile := sysenv.ProfileDir(sid)
	if profile == "" {
		return false
	}
	exe := filepath.Join(profile, "AppData", "Local", "Programs", "Arke", "arke.exe")
	image, err := e.Ops.ImagePath(oa.PID)
	if err != nil || !strings.EqualFold(image, exe) || !strings.EqualFold(oa.Image, exe) {
		return false
	}
	digest, err := procinfo.FileSHA256(exe)
	return err == nil && arkeRegistrationMatches(sid, exe, digest, arkeString) && e.stillReader(oa)
}

func arkeDelegateWrite(oa *detect.Access) bool {
	if oa == nil || oa.Op != detect.OpElevate || oa.Exited || oa.PID == 0 ||
		oa.Created == 0 || oa.UserID == "" || oa.Elevate == nil {
		return false
	}
	el := oa.Elevate
	folder, ok := classify.HijackPointByID("folder")
	return ok && el.Point == folder.ID && strings.EqualFold(el.Where, folder.Where()) &&
		!el.Removed && !el.Refused && el.Writer == "" &&
		strings.EqualFold(el.Value, "DelegateExecute") && strings.EqualFold(el.Data, arkeClass)
}

func arkeRegistrationMatches(sid, exe, digest string, matches func(registry.Key, string, string, string) bool) bool {
	classes := sid + "_Classes"
	command := classes + `\Folder\shell\open\command`
	server := `\CLSID\` + arkeClass + `\LocalServer32`
	quoted := `"` + exe + `"`
	return digest == arke152 &&
		matches(registry.USERS, command, "DelegateExecute", arkeClass) &&
		matches(registry.USERS, command, "", quoted+` "%1"`) &&
		matches(registry.USERS, classes+server, "", quoted) &&
		matches(registry.LOCAL_MACHINE, `Software\Classes`+server, "", quoted) &&
		matches(registry.LOCAL_MACHINE, `Software\Classes\AppID\`+arkeClass, "RunAs", "Interactive User")
}

func arkeString(root registry.Key, path, name, expected string) bool {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	defer key.Close()
	value, kind, err := key.GetStringValue(name)
	return err == nil && kind == registry.SZ && strings.EqualFold(value, expected)
}
