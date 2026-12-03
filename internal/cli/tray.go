package cli

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ABA in the taskbar's corner, and its window as you sign in (Windows:
// docs/tray.md). The service starts both in each person's session.

// traySupported: only Windows has the icon for now (a macOS menu bar item
// could come later).
var traySupported = runtime.GOOS == "windows"

// trayCmds are `aba tray` and `aba open-at-startup`, in Setup's group on
// Windows and hidden elsewhere.
func trayCmds() []*cobra.Command {
	tray := onOffSetting("tray", "ABA's icon in the taskbar's corner",
		"ABA's icon sits in the corner of the taskbar, next to the clock, for everyone who signs in to this PC:\n"+
			"it shows at a glance whether you're protected or something was caught, and opens ABA. On unless\n"+
			"switched off. (Windows may tuck it under the ^ arrow: drag it out to keep it in sight.)",
		func(c *config.Config) bool { return c.TrayOn() }, func(c *config.Config, on bool) { c.TrayOff = !on },
		"ABA's icon is in the taskbar's corner.", "No icon in the taskbar's corner.")
	startup := onOffSetting("open-at-startup", "Open ABA's window as you sign in",
		"Opens ABA's window each time someone signs in to this PC, the usual way: Windows asks for\n"+
			"administrator rights first. Off unless switched on.",
		func(c *config.Config) bool { return c.OpenAtStartup }, func(c *config.Config, on bool) { c.OpenAtStartup = on },
		"ABA's window opens as you sign in.", "ABA's window doesn't open by itself as you sign in.")
	return []*cobra.Command{tray, startup}
}

// onOffSetting is `aba <name> [on|off]` for a switch in the config that the
// service follows (install.Reload).
func onOffSetting(name, short, long string, get func(*config.Config) bool, set func(*config.Config, bool), onWords, offWords string) *cobra.Command {
	return &cobra.Command{
		Use:   name + " [on|off]",
		Short: short,
		Long:  long,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !traySupported {
				return platform.Unsupported("ABA in the taskbar's corner")
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				on := get(cfg)
				setDetails(map[string]any{"on": on})
				state := ui.Bad.Render("off")
				if on {
					state = ui.Good.Render("on")
				}
				fmt.Println(short + ": " + state + ".  " + ui.Hint("Change:", "aba "+name+" on|off"))
				return nil
			}
			var on bool
			switch strings.ToLower(args[0]) {
			case "on":
				on = true
			case "off":
			default:
				return exitf("use `aba %s on` or `aba %s off`", name, name)
			}
			if get(cfg) != on {
				set(cfg, on)
				if err := config.SaveConfig(cfg); err != nil {
					return err
				}
			}
			setDetails(map[string]any{"on": on})
			words := offWords
			if on {
				words = onWords
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + words)
			return install.Reload()
		},
	}
}
