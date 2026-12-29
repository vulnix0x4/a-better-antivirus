package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
)

// Which file was read, and by what name, gets from the watcher to the engine.
func TestStoreOpenKeepsWhichFileItWas(t *testing.T) {
	o := fanwatch.StoreOpen{Path: "/home/bob/.npmrc", Alias: "/home/bob/.cache/x", PID: 7, At: time.Now(), Dev: 3, Ino: 4}
	oa := realAccess(detect.RealStore{ID: "npm-token"}, "first", "npm", openOf(o), o.At, realFeed)
	if oa.Path != o.Path || oa.PID != 7 || oa.Real.As != o.Alias || oa.Real.FileDev != 3 || oa.Real.FileIno != 4 || oa.Real.First != "first" {
		t.Errorf("%+v (real %+v)", oa, oa.Real)
	}
}
