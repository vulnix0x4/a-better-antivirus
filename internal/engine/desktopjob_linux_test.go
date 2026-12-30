package engine

import (
	"os"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A desktop systemd starts isn't a job you scheduled: what is opened from it
// was "your scheduled job start-hyprland", and Always allow would have been
// for the whole desktop. A program systemd starts itself still is one.
func TestDesktopIsNoScheduledJob(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	systemd := procinfo.Ancestor{PID: 9, Image: "/usr/lib/systemd/systemd", CreateTime: 90}
	shell := procinfo.Ancestor{PID: 500, Image: "/usr/bin/bash", CreateTime: 5000}
	at := func(pid uint32, image string) procinfo.Ancestor {
		return procinfo.Ancestor{PID: pid, Image: image, CreateTime: int64(pid) * 10}
	}
	for _, c := range []struct {
		name  string
		chain []procinfo.Ancestor
		job   bool
	}{
		{"Hyprland", []procinfo.Ancestor{shell, at(21, "/usr/bin/Hyprland"), at(20, "/usr/bin/start-hyprland"), systemd}, false},
		{"sway", []procinfo.Ancestor{shell, at(20, "/usr/bin/sway"), systemd}, false},
		{"niri", []procinfo.Ancestor{shell, at(20, "/usr/bin/niri"), systemd}, false},
		{"GNOME", []procinfo.Ancestor{shell, at(20, "/usr/bin/gnome-shell"), systemd}, false},
		{"a timer's script", []procinfo.Ancestor{shell, systemd}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			top := c.chain[len(c.chain)-2]
			if !c.job && !desktopShell(top.Image) {
				t.Errorf("%s isn't taken for a desktop", top.Image)
			}
			for _, a := range c.chain {
				if _, err := os.Stat(a.Image); err != nil {
					t.Skip(a.Image + " isn't here")
				}
			}
			// (The record saw systemd start it: nobody took it over.)
			rec := map[uint32][]procinfo.Ancestor{}
			for i, a := range c.chain[:len(c.chain)-1] {
				rec[a.PID] = c.chain[i+1:]
			}
			e.Ops = &devOps{realOps: ops, cmd: map[uint32]string{shell.PID: "/usr/bin/bash -c 'git pull'", 20: top.Image}, rec: rec}
			startedBy(ops, 600, c.chain...)
			ops.images[600] = "/usr/bin/ssh"
			cr := e.ownerStarter(cls, classify.Verdict{}, 600, ops.CreateTime(600), "/usr/bin/ssh", provenance.Result{}, "1000")
			if job := cr.ask != nil && cr.ask.kind == askJob; job != c.job || cr.quiet {
				t.Errorf("job %v, quiet %v (%s); want job %v", job, cr.quiet, cr.how, c.job)
			}
		})
	}
}
