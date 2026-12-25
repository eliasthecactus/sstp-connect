# Changelog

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
