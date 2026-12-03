//go:build windows || linux || darwin

package main

import (
	"encoding/json"
	"io/fs"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/tray"
)

// trayWords are the icon's words in one language: the page's own catalogs
// (frontend/js/i18n, built in), so every language the app speaks says
// them, from the same files the translators keep.
type trayWords struct {
	lang, en map[string]string
}

// loadCatalog reads frontend/js/i18n/<lang>.js (`export default {…};`) from
// the built-in page. nil: no such language, or a broken file.
func loadCatalogFS(fsys fs.FS, lang string) map[string]string {
	b, err := fs.ReadFile(fsys, "js/i18n/"+lang+".js")
	if err != nil {
		return nil
	}
	s := strings.TrimSpace(string(b))
	s = strings.TrimSuffix(strings.TrimPrefix(s, "export default "), ";")
	var m map[string]string
	if json.Unmarshal([]byte(s), &m) != nil {
		return nil
	}
	return m
}

func newTrayWords(fsys fs.FS, lang string) trayWords {
	w := trayWords{en: loadCatalogFS(fsys, "en")}
	if lang != "en" {
		w.lang = loadCatalogFS(fsys, lang)
	}
	return w
}

func (w trayWords) lookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if m == nil {
			return "", false
		}
		// A translation of a Go sentence is kept under its English ("go:…");
		// the tray's are keys like any of the page's.
		s, ok := m[k]
		return s, ok && s != ""
	}
}

// text is m in this language (English where it's missing).
func (w trayWords) text(m tray.Msg) string {
	return m.Text(w.lookup(w.lang), w.lookup(w.en))
}

// say is the message with key alone.
func (w trayWords) say(key string) string { return w.text(tray.Msg{Key: key}) }
