# Reporting a false positive to antivirus companies

This is for the owner. When VirusTotal shows antivirus engines flagging a
**released** ABA file, report it to the companies behind those engines. Only
report files from a real release (the hashes in that release's
`SHA256SUMS.txt`). Test builds never reach users, so don't report them.

## Right now (2026-12-03): Defender blocks the v0.11.2 Setup

**Do this first: [send the v0.11.2 `ABA-Setup.exe` to Microsoft](#v0112-aba-setupexe-send-it-to-microsoft-now).**

- Windows Defender now **blocks the released v0.11.2 `ABA-Setup.exe`**
  (SHA-256 `546cd02b6d718f4e93495c7dc62caf708bcc94446d8f89b837cf04c5d270c705`,
  the one the website and the Latest release offer). It names it
  `Trojan:Win32/Wacatac.H!ml`. Tested 2026-12-03 on a real x64 Windows 11 PC
  (a VM) with Defender's normal settings and with its strictest cloud
  setting: double-clicking it fails with "Operation did not complete
  successfully because the file contains a virus". So **new Windows users
  can't install ABA from the Setup** until Microsoft clears it.
- VirusTotal agrees: 14 of 69 engines, Microsoft among them
  (`Trojan:Win32/Wacatac.B!ml`), plus Kaspersky, Symantec, Sophos, Avast/AVG
  and others: https://www.virustotal.com/gui/file/546cd02b6d718f4e93495c7dc62caf708bcc94446d8f89b837cf04c5d270c705
  On release day the same file was 2 of 69 with Microsoft clean.
- People who already have ABA are not affected: updates install `aba.exe`,
  not the Setup, and the released v0.11.2 `aba.exe` and `aba-app.exe` are
  clean in Defender (they scan clean and run in the VM; Microsoft is clean
  on VirusTotal). The PowerShell one-liner in the README also downloads
  `aba.exe` rather than the Setup, so it should work meanwhile (not tested
  end to end).
- **Nothing in ABA's code causes this.** Fresh builds of current `main`, of
  the two open pull requests (#123 admin-prompt traps, #124 Discord repair
  and shadow copies) and of all three together, built exactly the way a
  release is built, are clean in Defender: VirusTotal's Microsoft engine is
  clean on every `aba.exe`, `aba-app.exe` and `ABA-Setup.exe` (17 files), and
  in the VM each one scans clean and runs, and the combined Setup installs
  and passes `aba test` with no Defender event at all.
- **Why it happened:** the same thing as v0.10.2 (`Trojan:Win32/Malgent`,
  still flagged today: 16 of 63). A Setup that becomes the Latest release is
  downloaded and uploaded to VirusTotal many times (v0.11.2: 52 uploads,
  v0.10.2: 70), and after a day or two Microsoft's cloud starts flagging that
  file. The short-lived v0.11.0 and v0.11.1 Setups (2 uploads each) are still
  clean. Changing one byte of the flagged v0.11.2 Setup doesn't help (Defender
  then calls it `Trojan:Win32/Cloxer` or `Trojan:Win32/Bearfoos.B!ml`): the
  cloud recognises the file, so only Microsoft can clear it.

### Submit now, or put out a fresh release?

A fresh release alone would very likely install fine **at first** (every
fresh build tested today is clean), but from what happened to v0.10.2 and
v0.11.2 it would probably drift the same way within a few days of being the
Latest release, unless Microsoft has been told about it. So:

1. Submit the v0.11.2 Setup now (about 10 minutes, steps below). It helps the
   people trying to install today, whatever you decide about a release.
2. When the next release goes out, do the
   [release-day submission](#on-release-day-tell-microsoft-first) for its new
   Setup, `aba.exe` and `aba-app.exe` right after publishing.

Code signing (docs/windows-signing.md) would give the files a publisher that
builds reputation across releases; it is still off.

## Earlier (2026-11-30)

- v0.10.2 `ABA-Setup.exe` (`31ec5a9c…94f7`) was flagged the same way after
  release (`Trojan:Win32/Malgent`, now 16 of 63 on VirusTotal and still
  Microsoft). Its texts are in [v0.10.2 ABA-Setup.exe](#v0102-aba-setupexe-what-to-send)
  below. Only people downloading that old version see it, so it matters less
  than v0.11.2.
- **Kaspersky on macOS (`HEUR:Trojan-PSW.OSX.Agent.b`)** flagged the macOS
  `aba` and `ABA-macOS.pkg` up to v0.11 because of the plain list of real
  browser, keychain and Safari files the flight recorder watches. Fixed after
  v0.11: macOS builds carry that list scrambled
  (`internal/baits/storelist.txt` is the readable copy). Windows and Linux
  keep it plain (scrambled, Elastic flagged Windows `aba.exe`).
- The BitDefender "Generic.GoDiscorder" detection never reached a release; it
  was fixed in #66.

## v0.11.2 ABA-Setup.exe: send it to Microsoft now

File: `ABA-Setup.exe` from https://github.com/vulnix0x4/a-better-antivirus/releases/tag/v0.11.2
(about 20 MB). SHA-256:
`546cd02b6d718f4e93495c7dc62caf708bcc94446d8f89b837cf04c5d270c705`

1. **On the Mac** (a Windows PC deletes the file), download `ABA-Setup.exe`
   from the v0.11.2 release page and check it in Terminal:
   `shasum -a 256 ~/Downloads/ABA-Setup.exe` must print the hash above.
2. Open https://www.microsoft.com/en-us/wdsi/filesubmission
3. Choose **Software developer** and click **Continue**. Sign in with your
   Microsoft account (a personal Outlook/Hotmail/Live account is fine; no
   company account is needed). A developer submission is reviewed sooner
   than a home-user one.
4. Fill in the form (Microsoft words some fields slightly differently over
   time):
   - **Select the Microsoft security product used to scan the file:**
     *Microsoft Defender Antivirus (Windows 11)*.
   - **Company name:** `A Better Antivirus (open-source project)`.
   - Corporate-network / affected-organization questions: No / leave empty.
     Number of affected devices: the smallest choice (1-100) is fine.
   - **Select the file:** `ABA-Setup.exe` (no zip needed: the limit is 50 MB).
     If the form asks for a URL too, give
     `https://github.com/vulnix0x4/a-better-antivirus/releases/download/v0.11.2/ABA-Setup.exe`
   - **Should this file be removed from our database at a certain date?**
     *No — remove the file automatically after a period of inactivity*.
   - **Priority** (if asked): *Medium* (Microsoft keeps *High* for active
     malware outbreaks).
   - **What do you believe this file is?** *Incorrectly detected as
     malware/malicious*.
   - **Detection name:** `Trojan:Win32/Wacatac.H!ml`
   - **Definition version** (if asked): `1.463.586.0` (the security
     intelligence version that blocked it on 2026-12-03).
   - **Additional information** (English, at most 1900 characters; this
     text is about 1100): paste

     > This is the installer of A Better Antivirus v0.11.2, an open-source
     > program that protects Windows PCs from password stealers by planting
     > decoy files and stopping programs that read them
     > (https://github.com/vulnix0x4/a-better-antivirus). ABA-Setup.exe is an
     > Inno Setup 6.7.4 installer built by GitHub Actions from the public
     > source (installer/aba.iss). It carries ABA's own programs (aba.exe and
     > aba-app.exe, x64 and Arm64), which Microsoft Defender does not flag,
     > and runs `aba.exe install`, which installs ABA's Windows service. If
     > the PC lacks Microsoft's WebView2 runtime, it downloads Microsoft's own
     > WebView2 installer from microsoft.com and runs it only when it is
     > signed by Microsoft. The SHA-256 above is listed in the release's
     > signed SHA256SUMS.txt. The file was clean in Defender on release day
     > (2026-12-02); since 2026-12-03 Defender blocks it as
     > Trojan:Win32/Wacatac.H!ml (VirusTotal: Trojan:Win32/Wacatac.B!ml).
     > Fresh builds of the same source are not detected. It is the current
     > release, so new users can't install ABA. Please remove the detection.

5. Click **Submit** and keep the submission number. Its status is at
   https://www.microsoft.com/en-us/wdsi/submissionhistory and Microsoft
   answers by email, usually within a few days.
6. When the answer says the detection was removed, Defender stops blocking it
   after its next update (on a PC: Windows Security → Virus & threat
   protection → Protection updates → Check for updates). On VirusTotal,
   click "Reanalyze" on the file's page to see the new result.

Optional, same text with each company's own detection name: Kaspersky
(`Trojan-PSW.Win32.Stealer.dtcz`, https://opentip.kaspersky.com/), Avast/AVG
(`FileRepMalware`, one company, one report; its form is on VirusTotal's
list https://docs.virustotal.com/docs/false-positive-contacts),
Symantec (`Trojan.Gen.MBT`), Sophos (`Mal/Generic-S`), Trend Micro. See
[Symantec, Sophos and the others](#symantec-sophos-and-the-others) for their
forms. Defender is the one that matters most.

## Before you report

1. Open the release's `SHA256SUMS.txt` and copy the hash of each Windows
   file: `aba_<tag>_windows_amd64.exe`, `aba_<tag>_windows_arm64.exe`,
   `aba-app_<tag>_windows_amd64.exe`, `aba-app_<tag>_windows_arm64.exe` and
   `ABA-Setup.exe`. `famsvc.exe` (the service) is an exact copy of `aba.exe`,
   so it has the same hash.
2. Look up each hash at `https://www.virustotal.com/gui/file/<hash>`. If
   VirusTotal has never seen the file, upload it from the Mac: Windows
   Defender may delete it on a PC.
3. Write down which engines flag it and the exact name each one uses (for
   example `Generic.GoDiscorder.!s!.E.1E62EB44`).

## BitDefender (also clears 6 more engines)

These engines all use BitDefender's engine, so one report to BitDefender
usually clears all of them within a few days: **BitDefender, eScan
(MicroWorld-eScan), ALYac, Arcabit, VIPRE, Emsisoft, GData**.

- Form: https://www.bitdefender.com/submit. Choose "False Positive", give
  the detection name, and attach the file (the limit is 25 MB, so zip
  `aba.exe` first; `aba-app.exe` is also under 25 MB zipped).
- Also paste the VirusTotal link of the file.
- Text you can paste:

  > A Better Antivirus is an open-source program that protects Windows PCs
  > from password stealers (https://github.com/vulnix0x4/a-better-antivirus).
  > Your engine flags `<file name>` (SHA-256 `<hash>`) as `<detection
  > name>`. It contains Discord's name because it watches decoy Discord files
  > and can send its own alerts to the user's Discord webhook. It does not
  > steal or send anyone's data. The source code and the release checksums are
  > public. Please remove the detection.

If GData, Emsisoft or CTX (`exe.unknown.godiscorder`, which seems to copy
BitDefender's name) still flag it a week after BitDefender has cleared it,
report it to them as well. VirusTotal keeps the official list of where each
company takes reports: https://docs.virustotal.com/docs/false-positive-contacts

## Other engines that show up now and then

- **Microsoft (Windows Defender):** the most important one, because it
  deletes ABA on users' PCs. Sign in with your Microsoft account at
  https://www.microsoft.com/en-us/wdsi/filesubmission, choose "Software
  developer" and "Incorrectly detected as malware", and upload the file from
  the Mac (step by step: [v0.11.2 ABA-Setup.exe](#v0112-aba-setupexe-send-it-to-microsoft-now) above).
- **Bkav, Rising, Huorong:** small engines that use machine learning. Their
  hits come and go. Report them only if they stay for more than one release.
  Their addresses are in VirusTotal's list above.

## v0.10.2 ABA-Setup.exe: what to send

File: `ABA-Setup.exe` from https://github.com/vulnix0x4/a-better-antivirus/releases/tag/v0.10.2
SHA-256: `31ec5a9c1f97c2f269d58c5ec9a892b6385130642980fc601d07a9be9ff094f7`
(check it on the Mac with `shasum -a 256 ABA-Setup.exe` before uploading).

### Microsoft (do this one first)

1. On the Mac, go to https://www.microsoft.com/en-us/wdsi/filesubmission and
   sign in with your Microsoft account.
2. Choose **Software developer** (you publish this file; it is reviewed
   sooner than a home-user report).
3. Product: **Microsoft Defender Antivirus (Windows 11)**.
4. Upload `ABA-Setup.exe` (it is about 10 MB, under the limit; no zip needed).
5. "What do you believe this file is?": **Incorrectly detected as malware/malicious**.
6. Detection name: `Trojan:Win32/Malgent`
7. Additional information, paste:

   > This is the installer of A Better Antivirus v0.10.2, an open-source
   > program that protects Windows PCs from password stealers by planting
   > decoy files and stopping programs that read them
   > (https://github.com/vulnix0x4/a-better-antivirus). ABA-Setup.exe is an
   > Inno Setup 6.7.4 installer built by GitHub Actions from the public source
   > (installer/aba.iss). It carries two copies of aba.exe (x64 and Arm64),
   > which your engine does not flag, and runs `aba.exe install`, which
   > installs ABA's Windows service. The SHA-256 above is listed in the
   > release's signed SHA256SUMS.txt. A rebuild of the same source is not
   > detected, and changing any byte of this file removes the detection, so
   > it appears to be a detection of this single file. Users are installing
   > this version now. Please remove the detection.

8. Submit and keep the submission number. Microsoft usually answers in a few
   days by email. If they clear it, Defender stops flagging it after its next
   signature update (users can run "Check for updates" in Windows Security).

### Kaspersky (`Trojan-Downloader.Win32.Bitser.hyn`)

Kaspersky has flagged every released Setup after release (v0.9.0 `.hyt`,
v0.10.1 `.hyh`, v0.10.2 `.hyn`), even the signed v0.10.1, while fresh
builds of the same source are clean. So report each release.

- Look up the hash at https://opentip.kaspersky.com/ and use its request for
  a review, or email the file (zipped, password `infected`, password in the
  mail) to newvirus@kaspersky.com with the subject `False alarm`.
- Paste the Microsoft text above, with the detection name changed to
  `Trojan-Downloader.Win32.Bitser.hyn`. Add: "It downloads nothing in v0.10.2;
  it only runs the aba.exe it carries."

### Symantec, Sophos and the others

- **Symantec** (`Trojan.Malgent!ATN`, ATN means a reputation verdict):
  https://symsubmit.symantec.com/ choose "False positive", file or hash.
- **Sophos** (`Mal/Generic-S`): https://support.sophos.com/support/s/filesubmission
- Ikarus (`Trojan.SuspectCRC`), Google, Sangfor, Rising and DeepInstinct
  usually follow the big ones. Recheck a week after Microsoft and Kaspersky
  have cleared it and report only those still listed (addresses in
  VirusTotal's list above).

Use the same pasted text each time, with that company's detection name.

## On release day: tell Microsoft first

Microsoft's form has no "clean file, please pre-approve" choice: its choices
are about files that are already detected ("Incorrectly detected as
malware/malicious"). And a new Setup is clean on release day; the flag
arrives a day or two later, once many people have downloaded it (v0.10.2,
v0.11.2). So the routine is to check early and report the moment it shows:

1. Release day, right after publishing: look up the release's
   `ABA-Setup.exe`, `aba_<tag>_windows_amd64.exe` and
   `aba-app_<tag>_windows_amd64.exe` on VirusTotal (hashes from
   `SHA256SUMS.txt`) and note Microsoft's result. Clean is expected.
2. Each of the next three days, click "Reanalyze" on each file's VirusTotal
   page and look at the Microsoft line.
3. The day Microsoft shows a name (for example `Trojan:Win32/Wacatac.B!ml`
   or `Trojan:Win32/Malgent`), submit that file exactly as in
   [v0.11.2 ABA-Setup.exe](#v0112-aba-setupexe-send-it-to-microsoft-now),
   with the new version number, the new hash, that detection name, and the
   release date in the text. Don't wait for users to complain: a flagged
   Setup means nobody new can install ABA.

Code signing (docs/windows-signing.md) is what would stop this from
repeating each release: signed files carry the publisher's reputation from
one release to the next. It is still off.

## After reporting

Check again on VirusTotal after 3 to 7 days. On the file's page, click
"Reanalyze" so that VirusTotal asks the engines again; otherwise it shows
the old result.

## Checking a file yourself

- VirusTotal's "Microsoft" line is Defender's verdict. It comes from a
  scan run when the file was uploaded or last reanalyzed: click "Reanalyze"
  for today's answer.
- On a Windows PC, a manual scan can say "no threats" while Defender still
  refuses to *run* the file: the v0.11.2 Setup scanned clean and was blocked
  the moment it was started (2026-12-03). So the real test is starting the
  downloaded file (a test VM, never your own PC).
