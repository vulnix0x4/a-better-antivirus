package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

func updateCmd() *cobra.Command {
	var check bool
	c := &cobra.Command{
		Use:   "update",
		Short: "Install the latest signed version",
		Long: "Checks GitHub for a newer release. Updates are only installed if the release is signed\n" +
			"with A Better Antivirus' release key and the download matches its signed checksum.\n" +
			"Automatic updates can be turned on or off with `aba configure`.\n" +
			"`aba update channel beta` also takes betas, a few days before everyone else.",
		Example: "  aba update\n  aba update --check\n  aba update channel beta",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !check {
				if err := requireAdmin(); err != nil {
					return err
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			defer cancel()
			fmt.Println(ui.Dim.Render("Checking for a new version…"))
			cfg, _ := config.LoadConfig()
			channel, err := updateChannel()
			if err != nil {
				return err
			}
			rel, err := update.Find(ctx, channel)
			if err != nil {
				return err
			}
			autoLine := func() {
				if cfg == nil {
					return
				}
				if cfg.AutoUpdate {
					fmt.Println(ui.Dim.Render("Automatic updates are on."))
				} else {
					fmt.Println(ui.Dim.Render("Automatic updates are off. Turn them on with ") + ui.Code.Render("aba configure"))
				}
			}
			setDetails(map[string]any{"current": Version, "latest": rel.Tag, "url": rel.HTMLURL, "channel": channel,
				"available": update.Updatable(Version) && update.Newer(Version, rel.Tag)})
			if !update.Updatable(Version) {
				fmt.Printf("This is a %s build, which doesn't update itself. The latest release is %s.\n", Version, rel.Tag)
				return nil
			}
			if !update.Newer(Version, rel.Tag) {
				if update.IsBeta(Version) && channel == update.Stable {
					// Switched back from beta: the next release at least as new.
					fmt.Println(ui.Good.Render(ui.IconOK) + " You have the beta " + Version + ". You'll move to the next release once it's out (" + strings.SplitN(Version, "-", 2)[0] + " or newer).")
				} else {
					fmt.Println(ui.Good.Render(ui.IconOK) + " You're on the latest version (" + Version + ").")
				}
				autoLine()
				return nil
			}
			fmt.Printf("%s %s is available (you have %s)\n  %s\n", ui.Warn.Render(ui.IconArr), ui.Bold.Render(rel.Tag), Version, ui.Dim.Render(rel.HTMLURL))
			if check {
				fmt.Println(ui.Hint("Install it with", "aba update"))
				return nil
			}
			if !yesMode && ui.IsTTY() {
				ok := true
				huh.NewConfirm().Title("Install " + rel.Tag + " now?").
					Description("Protection pauses for a few seconds while the service restarts.").
					Affirmative("Update").Negative("Not now").Value(&ok).WithTheme(theme()).Run()
				if !ok {
					return nil
				}
			}
			var exe string
			steps := []install.Step{
				{Name: "Downloading " + rel.Tag, Run: func() (string, error) {
					step("Downloading " + rel.Tag)
					var err error
					exe, err = update.Download(ctx, rel, update.Dir(), channel)
					if err != nil {
						return "", err
					}
					update.Cleanup(exe)
					return "signature and checksum verified", nil
				}},
				{Name: "Installing and restarting the service", Run: func() (string, error) {
					step("Installing and restarting the service")
					log := logx.New(paths.LogFile(), false)
					arrives := update.AppArrives()
					if err := update.Apply(exe, log.Printf); err != nil {
						return "", err
					}
					oweAppNews(arrives)
					log.Printf("update: %s -> %s (aba update)", Version, rel.Tag)
					recordUpdated(Version, rel.Tag)
					return "", nil
				}},
			}
			fmt.Println()
			if err := ui.RunSteps("Updating A Better Antivirus", steps); err != nil {
				return err
			}
			fmt.Println("\n" + ui.Good.Render(ui.IconOK) + " Updated to " + rel.Tag + ".")
			autoLine()
			return nil
		},
	}
	c.Flags().BoolVar(&check, "check", false, "only check, don't install")
	c.Flags().BoolVarP(&yesMode, "yes", "y", yesMode, "don't ask for confirmation")
	c.AddCommand(updateApplyCmd(), updateAutoCmd(), updateChannelCmd(), updateDelayCmd())
	return c
}

// updateApplyCmd is run by the service, as the new (already verified) binary:
// it stops the service, swaps the files and starts the new version.
func updateApplyCmd() *cobra.Command {
	var file, from string
	c := &cobra.Command{
		Use:    "apply",
		Hidden: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			log := logx.New(paths.LogFile(), false)
			time.Sleep(time.Second) // let the service finish logging the hand-over
			arrives := update.AppArrives()
			if err := update.Apply(file, log.Printf); err != nil {
				log.Printf("update to %s failed: %v", Version, err)
				config.UpdateState(func(st *config.State) error {
					if st.Update == nil {
						st.Update = &config.UpdateStatus{}
					}
					st.Update.LastResult = "update to " + Version + " failed: " + err.Error()
					return nil
				})
				return err
			}
			log.Printf("update: %s -> %s (automatic)", from, Version)
			recordUpdated(from, Version)
			oweAppNews(arrives)
			return nil
		},
	}
	c.Flags().StringVar(&file, "file", "", "verified update to install")
	c.Flags().StringVar(&from, "from", "", "version being replaced")
	return c
}

// oweAppNews: the update that just went in brings the desktop app to a PC
// that didn't have it (it came along, or the new service fetches it): the
// service says so once, in a notification (see service.appNewsCheck). The
// app's "What's new" card does the rest the first time it opens.
func oweAppNews(arrives bool) {
	if !arrives {
		return
	}
	config.UpdateState(func(st *config.State) error {
		if st.AppNews == "" {
			st.AppNews, st.AppNewsSince = config.AppNewsOwed, time.Now()
		}
		return nil
	})
}

func recordUpdated(from, to string) {
	// Windows' "Installed apps" list shows the version too.
	install.RefreshApp(to)
	config.UpdateState(func(st *config.State) error {
		if st.Update == nil {
			st.Update = &config.UpdateStatus{}
		}
		st.Update.UpdatedAt = time.Now()
		st.Update.UpdatedTo = to
		st.Update.Latest = to
		st.Update.LastResult = "updated from " + from + " to " + to
		return nil
	})
}

// updateAutoCmd switches automatic updates on or off (what `aba configure`
// asks), without questions.
func updateAutoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "auto [on|off]",
		Short: "Whether updates install themselves",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if cfg.AutoUpdate {
					state = ui.Good.Render("on")
				}
				fmt.Println("Automatic updates are " + state + ".  " + ui.Hint("Change:", "aba update auto on|off"))
				return nil
			}
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.AutoUpdate = true
			case "off":
				cfg.AutoUpdate = false
			default:
				return exitf("use `aba update auto on` or `aba update auto off`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Automatic updates " + strings.ToLower(args[0]))
			return install.Reload()
		},
	}
}

// updateChannelCmd picks the update channel: stable (releases only, the
// default) or beta (betas too, a few days early). See docs/beta.md.
func updateChannelCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "channel [stable|beta]",
		Short: "Get new versions early (beta), or releases only (stable)",
		Long: "On the beta channel, this PC also gets betas: new versions a few days before everyone\n" +
			"else, signed and checked exactly like releases. When the release comes out, it moves to it.\n" +
			"Back on stable, a PC that runs a beta stays on it until a release at least as new is out:\n" +
			"ABA never installs an older version.",
		Example: "  aba update channel\n  aba update channel beta\n  aba update channel stable",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			cur := update.Channel(cfg.UpdateChannel)
			if len(args) == 0 {
				setDetails(map[string]any{"channel": cur})
				word := "stable (releases only)"
				if cur == update.Beta {
					word = "beta (new versions a few days early)"
				}
				fmt.Println("Update channel: " + ui.Bold.Render(word) + ".  " + ui.Hint("Change:", "aba update channel stable|beta"))
				return nil
			}
			want := strings.ToLower(strings.TrimSpace(args[0]))
			if want != update.Stable && want != update.Beta {
				return exitf("use `aba update channel stable` or `aba update channel beta`")
			}
			setDetails(map[string]any{"channel": want})
			if want != cur {
				if want == update.Beta {
					cfg.UpdateChannel = update.Beta
				} else {
					cfg.UpdateChannel = ""
				}
				if err := config.SaveConfig(cfg); err != nil {
					return err
				}
				// What the other channel last found isn't this one's to offer.
				config.UpdateState(func(st *config.State) error {
					if st.Update != nil {
						st.Update.Latest = ""
					}
					return nil
				})
			}
			switch {
			case want == update.Beta:
				fmt.Println(ui.Good.Render(ui.IconOK) + " This PC gets betas now: new versions a few days early, signed and checked like every release.")
			case update.IsBeta(Version):
				fmt.Println(ui.Good.Render(ui.IconOK) + " Back to releases only. You have the beta " + Version + ", and keep it until a release at least as new is out.")
			default:
				fmt.Println(ui.Good.Render(ui.IconOK) + " Releases only.")
			}
			if want == cur {
				return nil
			}
			return install.Reload()
		},
	}
}

// updateChannel is the channel this PC is on. The config is for
// administrators only, so without admin rights it comes from the status
// file the service writes; a PC where ABA isn't set up is on stable. If
// neither says, it's an error rather than a guess: a beta PC checked
// against releases only would say it's up to date when it isn't.
func updateChannel() (string, error) { return channelFrom(config.LoadConfig, config.LoadPublic) }

func channelFrom(loadConfig func() (*config.Config, error), loadPublic func() (*config.Public, error)) (string, error) {
	cfg, err := loadConfig()
	switch {
	case err == nil:
		return update.Channel(cfg.UpdateChannel), nil
	case errors.Is(err, config.ErrNotInstalled):
		return update.Stable, nil
	}
	if pub, perr := loadPublic(); perr == nil && pub.UpdateChannel != "" {
		return update.Channel(pub.UpdateChannel), nil
	}
	return "", exitf("can't tell which update channel this computer is on (stable or beta) without administrator rights: run it as administrator")
}

// updateDelayCmd sets how many days this PC must have known about a new
// version before automatic updates install it (config.UpdateDelayDays).
func updateDelayCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "delay [days]",
		Short: "How long a new version waits before installing itself",
		Long: "Automatic updates install a new version (release or beta) only once this PC has known about it\n" +
			fmt.Sprintf("for this many days (default %d, at most %d, 0 for no wait). A version made with a stolen key or\n", config.DefaultUpdateDelayDays, config.MaxUpdateDelayDays) +
			"from a taken-over account is usually found and pulled within a day or two; one pulled meanwhile\n" +
			"is never installed. A version marked urgent with the offline backup key doesn't wait, nor does\n" +
			"`aba update` by hand.",
		Example: "  aba update delay\n  aba update delay 7",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				days := int(cfg.UpdateDelay() / (24 * time.Hour))
				setDetails(map[string]any{"delayDays": days})
				fmt.Printf("New versions install themselves %d day(s) after this PC first sees them.  %s\n", days, ui.Hint("Change:", "aba update delay <days>"))
				return nil
			}
			days, err := strconv.Atoi(strings.TrimSpace(args[0]))
			if err != nil || days < 0 || days > config.MaxUpdateDelayDays {
				return exitf("give a number of days from 0 to %d", config.MaxUpdateDelayDays)
			}
			setDetails(map[string]any{"delayDays": days})
			cfg.UpdateDelayDays = &days
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Printf("%s New versions now wait %d day(s) before installing themselves\n", ui.Good.Render(ui.IconOK), days)
			return install.Reload()
		},
	}
}
