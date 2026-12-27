# Changelog

## 0.6.0 (27.12.2026)

### Added

- **Linux**, with the same functions as on the Mac. The settings are in the terminal: run `sstpconnect`. There are also
  the commands `up`, `down`, `status` and `log`.
  - Connecting needs no `sudo`, except once for the helper, and the VPN stays connected when the terminal closes.
  - The private key and the password are in the keyring of the desktop.
  - It can start at login and connect by itself, notices sleep and changes of the network, and shows a notification
    if the VPN ends for good.
  - Internal names need `systemd-resolved`, also with different DNS servers per domain.
  - The install script and the signed updates work on Linux too.
- `sstpconnect import` turns an Intune profile into settings for the command line.
- The command line asks for the password if it is not in a variable, so it does not end up in the history.

### Fixed

- The command line cleans up when its terminal is closed.

## 0.5.1 (26.12.2026)

### Changed

- SSTP Connect is a menu bar app now. A click on the shield opens a small panel with the state, **Connect** and
  error messages. The settings have their own window.
- The app is in the Dock only while the settings are open. Tools that quit apps after their last window, like
  Vorssaint, leave it and your connection alone.
- The shield shows an exclamation mark after an error. You also get a notification if a connection fails while
  neither the panel nor the settings are in front.

## 0.5.0 (26.12.2026)

### Added

- Connecting needs no administrator password any more. macOS asks for it once, to install a small helper,
  and once more after an update.
- Short names: `intranet` also finds `intranet.corp.example.com`. Load your profile again, or fill in
  **Domains for short names**.
- After sleep or a change of the network, a dead connection is noticed within about 10 seconds.
- A notification if the VPN ends for good while you use another app.
- The app can open at login and connect by itself.
- The proxy from the profile is used while connected. The VPN server is also reached through the HTTPS proxy
  of the Mac, if one is set.
- More time to approve a login on a phone (MFA), with a hint in the window.
- The app looks for updates once a day, not only when it opens.
- `sstpconnect uninstall` and a button in the app remove the helper.

### Changed

- PEAP logins without crypto binding are refused. NPS always sends it. For other servers, there is a switch, and
  `RequireCryptoBinding` in the profile is respected.
- DNS settings are no longer files in `/etc/resolver`. macOS removes them by itself, also after a crash.

### Fixed

- If your own network or another VPN used the same route, it was deleted when you disconnected. Now it is left
  alone, and the app tells you that this network does not go through the VPN.
- If the network went away during a new login, the app did not connect again.
- Unfinished settings were lost when the app was closed.
- Disconnecting took up to 45 seconds while macOS asked for the key in the Keychain.
- An old error message stayed in the window after disconnecting.
- A comma in a regular expression under **Server names** split it in two.
- One wrong value or an invisible character stopped the import of a whole profile.

## 0.4.0 (26.12.2026)

### Added

- Domains can have their own DNS servers, like with the NRPT rules of Windows.
- SSTP Connect is now available under the MIT license.

### Fixed

- If the DNS rules in a profile had different servers, all domains got all of them. Now every domain keeps
  its own.
- Two error messages named fields that have another name in the new app.

## 0.3.0 (26.12.2026)

### Added

- A native Mac app with a window and an icon in the menu bar replaces the settings page in the browser.
- The private key of the certificate is kept in the macOS Keychain and cannot be exported from there.
  The part that runs as root only gets signatures.
- The VPN password can be saved in the Keychain.
- Updates from GitHub releases, in the app and with `sstpconnect update`. Only signed releases are
  installed.
- `install.sh` installs the latest release or updates to it.
- GitHub workflows that test every change and publish a release for every version tag.

### Changed

- On the command line, the certificate file is now given after the settings file.

## 0.2.0 (25.12.2026)

### Fixed

- PEAP logins with NPS on Windows Server 2008 R2 and later: the client answered the capabilities
  request of the server with the user name. It now sends the answer from the specification.
- Connecting failed with "no default gateway found" if another VPN was already the default route.
- A `.p12` file that lists the CA certificate first was read wrongly.
- An IPv6 DNS server in the XML stopped the whole import. It is now skipped with a note.
- The route `0.0.0.0/0` had no effect, because macOS already has a default route.
- A login server certificate without any name crashed the program.
- If sending failed while data still came in, the connection hung instead of reconnecting.
- The command line version ended with an error code even if it had reconnected.
- Less work for every packet that is sent.

### Changed

- The app now contains one program for Apple silicon and Intel instead of a start script, and is signed
  locally.
- The Go modules can be updated again. `go.mod` pointed to folders that did not exist.

### Added

- README, changelog, `.gitignore`, `Makefile`.
- Test server and tests for the whole connection, for bad input and for the macOS network settings.

## 0.1

- First version.
