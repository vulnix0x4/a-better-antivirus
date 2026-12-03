# Setup's pictures

ABA-Setup.exe wears the ABA app's look: always dark, on ABA's near-black (`#0b0c0b`), with ABA's green
(`#6ee7a0`) and ice blue (`#a6dbff`).

| File | Where it shows |
|---|---|
| `welcome-<width>.png` | The tall picture on the first and the last page: ABA's ice gem over the tripwire web of baits. Its right edge fades into the page. |
| `header-<size>.png` | ABA's logo (the web with a caught virus) in the top right corner of every other page, without its tile. |
| `aba-setup.ico` | ABA-Setup.exe's own icon and the window's: ABA's logo, each size drawn for itself. |

Each picture comes in several sizes, the ones Inno Setup's help lists for 100% to 250% scaling. `aba.iss`
names them all, and Setup picks the one that fits the screen, so nothing is blurry.

## Making them again

They are rendered with three.js, so a change of look is a change of numbers, not a redraw:

```sh
cd installer/art/src
npm install       # three and playwright, the versions in package.json
node render.mjs   # writes ../welcome-*.png and ../header-*.png
```

It needs Google Chrome, ImageMagick (`magick`) and `pngquant`. The scene is `scene.html`; camera, light and
glow are in `look.json`. Each picture is rendered at twice its size, shrunk, and saved as a palette PNG
(a third of the size, no visible difference). Together they add about 0.4 MB to Setup.

## ABA's logo and icons

The logo is drawn in code: `src/logo.mjs` (a tilted pentagon web, ABA's traps, with a red virus caught on it).
It has a full version for 48 px and up and a small one (one ring, thicker threads, a bigger virus) for 32 px and
under. `src/icons.mjs` writes every icon from it:

```sh
cd installer/art/src
npm install
node icons.mjs
```

It writes the programs' icons (`cmd/*/winres/icon.ico`, `cmd/aba-app/winres/icon.png`,
`internal/install/appicon.png` and `toast-icon.png`), Setup's `aba-setup.ico` and `header-*.png`, the app's
`frontend/logo.svg` and `logo-big.svg`, and the website's `logo.svg`, `favicon.png` and `apple-touch-icon.png`.
Then run `go run ./scripts/winres` and `node cmd/aba-app/uitest/site-demo.mjs` (and `go run ./scripts/sitei18n`).
`node tray.mjs` writes the four icons of ABA's icon by the clock (`cmd/aba-app/winres/tray-*.ico`: the small
logo, with a red or amber mark, or greyed out; [docs/tray.md](../../docs/tray.md)); `PREVIEW=<folder>` also writes
PNGs to look at. Run `go run ./scripts/winres` after it too.
`site/og.jpg` is a picture, not rendered here: its two logos were painted in by hand.
