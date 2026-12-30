package classify

import "strconv"

// A shell typed into that looks away from its terminal for a moment.
//
// Whether someone types into a shell is read off its standard input
// (inspect). A line editor written in the shell itself (ble.sh, for bash)
// points that at /dev/null while it works out what to suggest, in the shell
// and in the copies of itself it forks for it. Pausing in the middle of
// "scp host:D" then has ssh list the files there, and that ssh was "started
// by a shell running commands that were piped into it", or by nothing typed.
//
// /dev/null alone says nothing: a script piped into a shell can point the
// shell there too, once it runs. So the terminal the shell is controlled
// from counts as its input only where it can't be such a script:
//
//   - the shell leads its session, and what started it is a program that
//     hands out terminals: it is the one opened in that window;
//   - or it's a fork of a shell typed into, never a shell started anew
//     (curl … | bash is one, whatever it's called and shows).
//
// Whether a person is at that terminal is judged after this, as for any
// other (heldTerminals).
func awayTerminals(links []link) []link {
	for i := len(links) - 2; i >= 0; i-- {
		l, up := &links[i], &links[i+1]
		if l.kind != kindShell || l.code != codeInput || l.terminal != "" || l.pid == 0 || l.tty == 0 || view.Stdin(l.pid) != "/dev/null" {
			continue
		}
		switch {
		case typedShellLink(up) && up.tty == l.tty && up.image == l.image && view.Forked != nil && view.Forked(l.pid, up.pid):
			l.terminal = up.terminal
		case up.pid != 0 && givesTerminals(up) && view.Leads != nil && view.Leads(l.pid):
			l.terminal = ttyName(l.tty)
		}
	}
	return links
}

// ttyName is the terminal with device number n, as /proc/<pid>/stat gives
// it: a window's (/dev/pts/3) or a text console (/dev/tty1), "" for others.
func ttyName(n int) string {
	major, minor := n>>8&0xfff, n&0xff|n>>12&0xfff00
	switch {
	case major >= 136 && major <= 143:
		return "/dev/pts/" + strconv.Itoa((major-136)<<8+minor)
	case major == 4 && minor > 0 && minor < 64:
		return "/dev/tty" + strconv.Itoa(minor)
	}
	return ""
}
