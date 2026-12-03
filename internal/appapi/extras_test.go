package appapi

import (
	"slices"
	"testing"
)

// The extras' actions: the page names an alert, a bait or a step by ID
// and an address by its number; never an address, a path or free text.
func TestExtrasActs(t *testing.T) {
	const id = "20261127-140207-7f3a"
	ex := Exists{Alert: func(x string) bool { return x == id }, Bait: func(x string) bool { return x == "discord" }}
	ok := []struct {
		kind, id, arg string
		want          []string
	}{
		{ActWebhookDelete, id, "1", []string{"ioc", "webhook-delete", "--json", "--yes", "--", id, "1"}},
		{ActBotReport, id, "12", []string{"ioc", "bot-report", "--json", "--yes", "--", id, "12"}},
		{ActStepDone, id, "0a1b2c3d4e5f", []string{"alerts", "done", "--json", "--yes", "--", id, "0a1b2c3d4e5f"}},
		{ActStepUndo, id, "0a1b2c3d4e5f", []string{"alerts", "done", "--undo", "--json", "--yes", "--", id, "0a1b2c3d4e5f"}},
		{ActBaitReplant, "discord", "", []string{"bait", "replant", "--json", "--yes", "--", "discord"}},
		{ActWeeklySummary, "", "on", []string{"phone", "weekly", "on", "--json", "--yes"}},
		{ActWeeklySummary, "", "off", []string{"phone", "weekly", "off", "--json", "--yes"}},
		{ActTray, "", "off", []string{"tray", "off", "--json", "--yes"}},
		{ActOpenAtStartup, "", "on", []string{"open-at-startup", "on", "--json", "--yes"}},
	}
	for _, c := range ok {
		got, err := Command(c.kind, c.id, c.arg, ex)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s %q %q: %q %v", c.kind, c.id, c.arg, got, err)
		}
	}
	bad := []struct{ kind, id, arg string }{
		{ActWebhookDelete, id, ""}, {ActWebhookDelete, id, "0"}, {ActWebhookDelete, id, "01"}, {ActWebhookDelete, id, "1000"},
		{ActWebhookDelete, id, "-1"}, {ActWebhookDelete, id, "--yes"}, {ActWebhookDelete, id, "https://discord.com/api/x"},
		{ActWebhookDelete, "20261127-140207-0000", "1"}, {ActWebhookDelete, "--json", "1"}, {ActWebhookDelete, "", "1"},
		{ActBotReport, id, "x"}, {ActBotReport, "nope", "1"},
		{ActStepDone, id, ""}, {ActStepDone, id, "1"}, {ActStepDone, id, "0A1B2C3D4E5F"}, {ActStepDone, id, "0a1b2c3d4e5f0"},
		{ActStepDone, id, "--undo"}, {ActStepUndo, "20261127-140207-0000", "0a1b2c3d4e5f"},
		{ActBaitReplant, "chrome", ""}, {ActBaitReplant, "discord", "x"}, {ActBaitReplant, "--all", ""}, {ActBaitReplant, "", ""},
		{ActWeeklySummary, "", ""}, {ActWeeklySummary, "", "yes"}, {ActWeeklySummary, "x", "on"},
		{ActTray, "", ""}, {ActTray, "", "--json"}, {ActTray, "x", "on"}, {ActOpenAtStartup, "", "yes"}, {ActOpenAtStartup, "", "on off"},
	}
	for _, c := range bad {
		if got, err := Command(c.kind, c.id, c.arg, ex); err == nil {
			t.Errorf("%s %q %q: took it: %q", c.kind, c.id, c.arg, got)
		}
	}
}
