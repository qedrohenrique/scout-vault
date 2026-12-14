# Changelog

Every change that matters to Scout Vault users. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Downloads are on the
[GitHub Releases](https://github.com/qedrohenrique/scout-vault/releases) page.

## [0.16.1] - 2026-12-14

### Fixed
- Saving a login no longer duplicates its first website. The server's legacy single-website
  field was sent back along with the list, and the server added it to the list again.
  Items that already have a repeated website: remove the copy in the editor and save once.

## [0.16.0] - 2026-12-06

### Added
- **Reorder your folders**: right-click a folder in the sidebar and use the up/down arrows
  next to the icon search to move it above or below its neighbors (subfolders move with
  their folder and are ordered among themselves). The order is kept on this computer;
  new folders go at the end of their level, alphabetically.

### Fixed
- Scrolling the icon menu of a sidebar entry no longer scrolls the sidebar behind it too:
  only what's under the mouse scrolls.

## [0.15.0] - 2026-12-06

### Added
- **Settings has an index** on the side, like a long article's: click a section to jump to it;
  the section you're reading stays highlighted. Hidden in narrow windows.
- **Brand icons for folders and the sidebar**: the icon menu of a folder or filter offers the
  same brands as the item picker (Google, GitHub, YouTube…), searchable by name.

## [0.14.0] - 2026-11-25

### Security
- **Updates can't be downgraded**: the release signature (`.release.sig`) now covers the file's
  name, version and SHA-256, and the updater only installs a file whose signature matches the
  version it is offered as. Someone who can edit the release page can no longer pass an old
  signed installer off as a new version. (The plain `.sig` is still published for apps up to 0.13.)
- From 1.0 on, the updater only offers pre-releases (`-rc` versions) to people already on one.
- The release signing key is used only by a separate workflow job, in a protected `release`
  environment, that compiles and installs nothing; the build job no longer sees it. All GitHub
  Actions are pinned to commit SHAs.
- `url` updated to 2.5.9 (RUSTSEC-2026-0592).
- **Auto-type always asks first**: `Ctrl+Alt+A` opens the HUD even when a single login matches,
  names the program it will type into, and warns in web browsers, where the window title is the
  page's `<title>` and a phishing page can pretend to be any site.
- **Attachments**: programs, scripts, shortcuts and macro documents are never opened (use
  "Save as" if you trust them); invisible direction characters are removed from file names; the
  copies get the Mark-of-the-Web, so SmartScreen and Office's Protected View treat them as
  downloaded.
- **Website icons** are only asked for addresses that start with `http://` or `https://`, so a
  compromised server can't make the app send it a password moved into the address field.
- **Browser channel**: requests for passwords, cards and identities are limited (12 a minute)
  and the app warns when the limit trips; requests from the browser no longer keep the vault
  from locking by itself.
- The [threat model](docs/THREAT-MODEL.md) now says plainly what malware running as you can do.

## [0.13.0] - 2026-11-21

### Security
- **Signed updates**: the release workflow signs the installer and the zip (Ed25519, `.sig` next
  to each file), and the in-app updater only runs an installer whose signature matches the key
  built into the app. Releases without a signature are refused by the updater.
- A written [threat model](docs/THREAT-MODEL.md): what is protected, against whom, and the known
  residual risks.
- Browser extension: the "save this login?" prompt uses the address of the frame that sent the
  login, as the browser reports it, never one the page claims.

### Fixed
- Accessibility: every icon-only button has an accessible name for screen readers, and the light
  theme's secondary text is a little darker so it meets WCAG AA (4.5:1) on every surface (a test
  now checks both themes with every accent).
- Updating from inside the app is refused while an item is open in the editor or a change is
  being sent (the app closes during the update and would lose it). If an update started by the
  app fails or is canceled, the installer opens the version still installed.

### Added
- **Cards and identities in the browser**: the extension's popup lists them (names, brand and last
  digits only) and fills checkout and address forms — Portuguese and English labels,
  `autocomplete` fields, month/year selects or a single "MM/YY" field. The data leaves the app
  only after the click; items that ask for the master password stay out.
- **Forms inside iframes**: the in-field menu and login saving work in embedded frames too, each
  using the frame's own address.
- **Firefox**: the app registers itself for Firefox's native messaging too, and each release
  carries store packages of the extension (Chrome Web Store / Edge Add-ons and Firefox).
- **winget manifests** generated for each release (to submit to microsoft/winget-pkgs), a
  [privacy policy](docs/PRIVACY.md) and the [store listing texts](docs/STORE-LISTING.md).
- **Export** (Settings → Data → Export…): saves the personal vault to a password-protected
  JSON (default; encrypted with a password chosen for the file, opens in Bitwarden too), a
  plain JSON or a CSV (logins and notes). Asks for the master password first; organization
  items and the trash stay out, as in Bitwarden.
- **Import of password-protected exports**: Bitwarden's "password protected" JSON (and Scout
  Vault's own) now opens after typing the file's password.
- **Search in the icon pickers** (the item's icon and the sidebar's right-click menu): type a
  name or a word in Portuguese or English (e.g. "jogo", "banco", "cartão", "github") to filter
  the icons and brands; accents and case don't matter.

## [0.12.1] - 2026-11-20

### Fixed
- The "← Back" arrow of Settings, Profile, Generator, Password health and Import sits on the
  text's line (it looked higher than the word).

### Changed
- Development: dependencies only keep line tables in debug builds, which halves the UI tests'
  debug database (it had outgrown the Windows linker).

## [0.12.0] - 2026-11-20

### Added
- **Updates inside the app**: on start and twice a day (Settings → About → "Check for updates
  automatically", on by default) the app asks GitHub whether there's a newer version; a button
  in the title bar and Settings → About show it. "Update now" downloads the installer, checks it
  against its published SHA-256 and runs it silently: the app closes and opens again on the new
  version. Copies from the zip open the release page instead. Nothing from the vault is sent.

### Fixed
- Settings → About: "Source code" now has the GitHub icon; the `<>` icon sat higher than the
  text next to it.

## [0.11.4] - 2026-11-20

### Changed
- **Enter confirms "Type anyway"** in the `Ctrl+Alt+A` prompt (Esc still cancels). In the other
  notices, Enter closes them.

### Fixed
- In the sidebar, the section arrow and the Folders "+" button sit on the heading's center line
  (they were at different heights).
- The `Ctrl+Alt+A` notices (e.g. "can't check the field, type anyway?") were cut at the card's
  edge; the message now wraps.

## [0.11.3] - 2026-11-20

### Fixed
- The "Types" heading in the sidebar no longer stretches over all the empty space, which left
  a big gap above and below it (introduced with collapsible sections in 0.11.0).

## [0.11.2] - 2026-11-20

### Added
- **Favorite from the item**: a star next to the item's name marks or unmarks it as a favorite
  right away, without opening the editor (organization items too: favorites are per person).

### Fixed
- The test run no longer aborts on machines with few cores (as the CI runner): website icons
  are only downloaded by the real app, not during the UI tests.

## [0.11.1] - 2026-11-19

Not published: its release build stopped at the tests (fixed in 0.11.2, which carries its
changes).

## [0.11.0] - 2026-11-19

### Added
- **Collapsible sidebar sections**: click "Quick access", "Types", "Organizations" or "Folders"
  to collapse or expand it. The choice is remembered between sessions.
- **Custom icons in the sidebar**: right-click an entry (a type, folder, organization,
  collection, "All items", "Trash"…) to choose its icon and color, or go back to the default.

## [0.10.0] - 2026-11-19

### Added
- **Import** (Settings → Data → Import…): bring items from a Bitwarden export (JSON without
  password, or CSV) or from a browser's passwords CSV (Chrome, Edge, Brave, Opera, Firefox,
  Safari, and other CSVs with the usual columns). A preview shows the types, folders and entries
  left out; items already in the vault are skipped (optional). Everything is encrypted on this
  computer and sent in one request; existing folders with the same name are reused.

### Changed
- A thin line now separates the title bar from the vault, from the sidebar's edge to the
  window's.

### Security
- **SSH agent: keys that ask for the master password** (items with "re-prompt" on) now need
  the master password in the approval prompt for every signature, and are never remembered.
  Before, a plain "Allow" was enough.
- **SSH agent: programs are identified by their full path** (and their parent's). The prompt
  shows where the program runs from, and "Don't ask again" only covers that exact program, so
  another executable that merely calls itself `ssh.exe` (from `%TEMP%`, say) is asked again.

## [0.9.0] - 2026-11-18

### Added
- **SSH keys**: create them in the app ("New item" → SSH). A new item comes with a fresh
  Ed25519 key; you can also paste or import an existing private key (OpenSSH `id_ed25519` /
  `id_rsa` / ECDSA, with or without a passphrase, PuTTY `.ppk` and RSA PEM). The public key and
  the fingerprint are worked out from the private key, and keys are saved in OpenSSH format,
  like the Bitwarden apps.
- **SSH agent** (Settings → SSH): `ssh` and `git` use the open vault's SSH keys through
  Windows' OpenSSH pipe. Each signature asks first, showing which program wants which key
  (optionally confirmed with Windows Hello), and can be remembered for 10 minutes. Locking the
  vault removes the keys. Windows' own "OpenSSH Authentication Agent" service must be stopped.
- **Crop the profile photo**: after choosing a picture, drag it and zoom to frame it in the
  circle; "Center" puts it back in the middle.

### Fixed
- Non-square profile photos no longer show with flat sides: the photo is saved square (at most
  512 px) and older photos show their middle. Phone photos come out the right way up (EXIF).

## [0.8.0] - 2026-11-17

### Added
- **Installer** (`scout-vault-X.Y.Z-setup.exe`): installs for your user only, without
  administrator, with a Start menu shortcut, an entry in "Installed apps" and a clean uninstall
  (it asks before deleting your local data). Running a newer installer updates the app, even
  while it is open in the tray. The zip stays available.
- **Start with Windows** (Settings, and a checkbox in the installer): the app opens hidden in the
  tray when you sign in, with the shortcuts and browser autofill ready.

## [0.7.0] - 2026-11-17

### Added
- **Passphrases** in the generator (`Ctrl+G`): 3 to 10 words from the EFF list, with a choice of
  separator, capitals and a number. The strength shows the real entropy (~12.9 bits a word).
- **Username generator:** a random word (with or without capitals and digits) or your email with a
  `+tag` (`you+word@example.com`), which lands in the same inbox and shows who leaked it.
  The generator remembers which of the three you used last.
- **Website icons** in the list and in quick search, for logins with no chosen icon and no known
  brand. They come from your server's icon service (only the site's address is sent), stay in
  memory only and can be turned off in Settings.
- **Any color:** the accent color (Settings) and item icon colors take any color from a color
  picker (palette, HSL sliders or hex), besides the built-in ones. Free accents are adjusted so
  button text stays readable in light and dark mode.
- **Profile photo:** choose an image on the profile screen; a copy is kept in the app folder on
  this computer (never sent to the server) and shows in the profile and the sidebar.

### Changed
- The generator was redesigned: a large result with digits and symbols in color, a strength
  meter, sliders for length and words, and character sets as chips.
- Generator and password health have the same fixed "Back" button as the other screens.
- The icon picker expands when it opens and collapses when it closes.

## [0.6.1] - 2026-11-17

### Added
- **About** in Settings: version, links to the source code, release notes and issue reporting,
  license, credits and the unofficial-project notice.

### Changed
- The account at the bottom of the sidebar shows an avatar with your initials, your name and
  email, and an arrow — clearly a button to the profile screen.
- Profile screen with more color: a header in your avatar's color, colored icons on each row,
  colored tiles for the vault counts and on/off pills. The "Open settings" button left it.

## [0.6.0] - 2026-11-17

### Added
- **Shortcuts in settings:** the global shortcuts (fill in other apps, quick search) can be
  changed — click, press the new combination, done. Esc cancels; combinations without
  Ctrl/Alt/Win or already used by the other shortcut are refused; "Back to default" undoes.
- **Profile screen** (click your email at the bottom of the sidebar): name, email and badges
  (Premium, email verified, 2FA), server, sign-in method, account creation date, this device,
  organizations, the vault in numbers and what this computer remembers. From there: open the
  web vault (to change password, email or 2FA) or sign out.

## [0.5.0] - 2026-11-16

### Added
- **Auto-type checks the field before typing the password:** Windows UI Automation must say the
  focused field is a password field, or Scout Vault stops (the cursor could be in a chat box).
  Apps that don't tell their fields get a confirmation in the HUD before anything is typed.

### Changed
- The HUD fits its content (a short list makes a short window) and, like the tray menu, is
  translucent over a blurred backdrop. **Settings → Appearance → Floating windows opacity** is a
  slider from 1% to 100% (default 92%).
- The window's title bar (minimize, maximize, close) is drawn by the app in the screen's own
  colors — the sidebar's column continues up to the top — so window and app read as one piece.
  The logo sits in it, over the sidebar, and the vault's actions (sync, password health,
  generator, settings, lock) moved from the sidebar's footer to its right side.
- In the item icon picker, the colors come first, above the icons and brands.
- Settings: a **Back** button fixed on the left replaces the close button at the top, so you
  don't have to scroll back up to leave.
- Signed out, `Ctrl+Alt+A` and quick search show a compact login (2FA, new-device code, SSO)
  inside the HUD instead of the main window.
- Auto-type messages (stopped, couldn't type) show up in the HUD, not as a toast in the
  main window.

### Fixed
- The HUD and the tray menu no longer show a dark, blurred margin around the card: the window is
  now exactly the card's size, with corners rounded by Windows.

## [0.4.1] - 2026-11-16

### Changed
- **Auto-type HUD:** when `Ctrl+Alt+A` can't pick the login from the window title, a floating
  HUD opens apart from the main window, with only the search, the logins and a close button.
- With the vault locked, `Ctrl+Alt+A` and quick search no longer bring up the main window:
  within the "ask for the password on open" period they open without asking; otherwise the HUD
  itself asks for the vault password.
- The item icon picker closes when you click outside it.

## [0.4.0] - 2026-11-16

### Added
- **Global quick search** (`Ctrl+Shift+Space`): from any app, a small window to find an item
  and fill it (`Enter`), copy the password, username or code (`Ctrl+P`/`Ctrl+U`/`Ctrl+T`) or
  open it in Scout Vault (`Ctrl+O`). Items that ask for the vault password still ask.
- **Menu in login fields** (extension): the Scout Vault icon shows up in the username or
  password field; a click, `Alt+↓` or `Alt+Shift+L` show the site's logins to fill right there.
  It can be hidden per site or turned off in the popup.
- **English interface**: the app and the extension now speak Portuguese (pt-BR) and English. The
  app follows the Windows language and can be switched in **Settings → Language**, instantly.
- **Password health** (`Ctrl+Shift+H`): a score plus weak, reused and old passwords, and an
  on-demand check against Have I Been Pwned. Only the first 5 characters of each password's SHA-1
  hash leave the computer (k-anonymity).
- **Item icons:** click the icon in an item's detail to pick one of 50+ icons and a color. Your
  choice stays on this computer; the item doesn't change on the server.
- **Brand icons:** 46 well-known services (Google, Claude, Riot Games, Valorant, Discord,
  Instagram, Steam, Nubank…) from Simple Icons (CC0). Logins whose address belongs to one of them
  show the brand on their own; a manual choice still wins.
- **Clear the clipboard after** 10 s, 30 s, 1 min, 2 min or never (Settings).
- **Lock on minimize** (Settings), also when the window closes to the tray.

### Changed
- Texts reviewed to be shorter and more direct; "master password" became **vault password**.
- GitHub Actions updated (checkout, setup-python, upload/download-artifact, CodeQL).
- Repository documentation, scripts and code comments translated to English.
- New **monochrome logo**: graphite tile with a white glyph, in the app, the executable, the tray,
  the extension and the README.
- Item names, labels and section titles use a slightly heavier font weight.
- The auto-type picker (`Ctrl+Alt+A`) and quick search show each item's custom icon and color.

### Fixed
- Tray menu: no more darker frame around the card, and the header's color no longer leaks past
  the rounded corners.
- The entry screen's animated background no longer freezes when the window loses focus (it
  still stops while minimized).

## [0.3.0] - 2026-11-15

### Added
- **Save logins from the browser:** after signing in to a site, the extension asks
  "Save this login in Scout Vault?" or "Update the password for …?". Nothing is saved without
  the click; the old password goes to the history. With the vault locked, the app asks for the
  password and saves right after. The extension now runs on all sites (the browser warns when
  updating).
- **Unlock with Windows Hello** (face, fingerprint or PIN). The vault key is encrypted by a
  Windows Hello signature; changing the master password or signing out removes the setup.
- **Background sync:** every minute the app asks the server whether the vault changed and, if it
  changed on another device, updates on its own.
- **Ask for the master password** on marked items (as in Bitwarden): show, copy, edit and type
  wait for the confirmation; the extension doesn't fill these items.
- **Lock together with Windows** (Win+L, sleep and hibernation).
- **Tray menu** with quick access to pinned items (copy username, password or code),
  "Generate and copy password" and "Sync now".
- **Items in organizations:** choose the organization and the collections in the form;
  collections in the sidebar.
- **Configurable session:** open without a password for N days, ask for a full login every N
  days and idle lock time.
- **Drag and drop:** items into folders and folders into other folders (subfolders).
- `CHANGELOG.md` (this file) and automatic releases: pushing a `vX.Y.Z` tag tests, builds,
  packages and publishes the release with that version's notes.

### Changed
- The tray's right-click menu is drawn by the app itself, with the theme and the accent color.
- Changing the theme, accent color, text size or corners transforms the interface in place: each
  color goes from the old one to the new one, and between light and dark a wave starts from the
  clicked button ("Motion: Still" switches directly).
- Clicking an item in the list shows the item even with a form open.
- Roadmap redone with a comparison against Bitwarden, 1Password, KeePassXC and Proton Pass.
- CI on GitHub Actions: formatting, clippy and tests on Windows, core tests against a
  throwaway Vaultwarden, cargo-deny, CodeQL and Dependabot.

## [0.2.0] - 2026-11-14

### Added
- **Folders:** create, rename and delete from the sidebar.
- **Quick access:** items pinned to the top of the sidebar.
- **Easier attachments:** click or drag files in the form and in the item detail; a clear
  message when the account can't upload attachments (Premium).
- **Windows tray:** closing the window keeps the app running; opening it again just shows the
  window.
- **Toasts** for notices and errors.
- **Animations** on screens, sidebar, selection, sync and loading
  (Settings → Motion → Still turns them off).

### Changed
- More compact form: short fields side by side and examples inside the fields.

## [0.1.0] - 2026-11-14

First test version.

### Added
- Login with email and master password, 2FA (authenticator, email, YubiKey, security
  key/Windows Hello, Duo) and company SSO; bitwarden.com, bitwarden.eu or Vaultwarden.
- Remembered session: opens asking only for the master password, even without internet.
- Search, filters, live authenticator code; copies disappear after 30 s and stay out of Win+V.
- Create and edit logins, notes, cards and identities; trash; password history; data from
  other apps (passkeys, URI rules) preserved.
- Attachments: attach, open, save and remove.
- Fill in Windows apps with `Ctrl+Alt+A`.
- Extension for Chrome, Edge and Brave that fills logins.
- Password generator, light/dark themes and accent color.

[Unreleased]: https://github.com/qedrohenrique/scout-vault/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/qedrohenrique/scout-vault/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/qedrohenrique/scout-vault/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/qedrohenrique/scout-vault/releases/tag/v0.1.0
