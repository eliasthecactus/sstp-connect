# SSTP Connect

A small SSTP VPN client for macOS that works with Microsoft RRAS and NPS. macOS has no SSTP client
of its own. This one is a native app without `pppd`, kernel extension or virtual machine.

- Reads the ProfileXML that you deploy with Intune, or you fill in everything by hand.
- Logs in with a certificate or a password: EAP-TLS, PEAP with EAP-TLS, PEAP with MS-CHAPv2.
- Keeps the private key in the macOS Keychain. It cannot be exported from there.
- Sets routes and DNS for your internal domains, and removes them again when you disconnect.
- Reconnects by itself after a lost connection. An icon in the menu bar shows the state.

> **Status:** tested on macOS against the test server in this repository. Not tested yet against a
> real RRAS and NPS server. See [What is tested](#what-is-tested).

## Install

You need macOS 13 or later. This installs the latest release in `/Applications`, or updates it:

    curl -fsSL https://raw.githubusercontent.com/eliasthecactus/sstp-connect/main/install.sh | sh

While the repository is private, the script needs `gh`, signed in, and you have to get it this way:

    gh api repos/eliasthecactus/sstp-connect/contents/install.sh -H "Accept: application/vnd.github.raw" | sh

To build it yourself, you need Go 1.26 or later and Xcode or its command line tools:

    make install

If you download the zip with a browser instead, macOS blocks the app because it is not signed by
Apple. Allow it once:

    xattr -dr com.apple.quarantine "/Applications/SSTP Connect.app"

### Updates

When you open the app, it asks GitHub for the newest release. If there is one, an **Update** button
appears. Nothing is installed without a click, and not while you are connected. This needs a public
repository. The same from the command line:

    "/Applications/SSTP Connect.app/Contents/MacOS/sstpconnect" update

The app and the script only install a release with a valid signature.

After an update, macOS asks once more whether SSTP Connect may use the key in your Keychain. Enter your
Mac password and choose **Always Allow**. The reason is that the app is not signed with an Apple
Developer ID, so every version is a new program for macOS.

## Use

1. Open **SSTP Connect**.
2. **Load Intune Profile**: the ProfileXML of the *user* tunnel. An EAP-only XML fills in just the login part.
   Without an XML, fill in the fields by hand.
3. Choose your **Certificate**. If it is not in the Keychain yet, click **Import .p12** and enter the
   password of the file. You need it only once and can delete the file afterwards. Not needed for
   password logins.
4. Click **Connect**. macOS asks for an administrator password, because only administrators can create
   a network interface.

You can close the window, the connection stays up. The icon in the menu bar opens it again. **Quit**
disconnects.

| Login in the app | EAP types in the XML |
| --- | --- |
| Certificate (EAP-TLS) | 13 |
| Certificate inside PEAP | 25 with 13 inside |
| User name and password | 25 with 26 inside |

From the command line, with the settings saved by the app and the certificate as a file:

    sudo P12_PASSWORD=... "/Applications/SSTP Connect.app/Contents/MacOS/sstpconnect" \
      connect ~/Library/Application\ Support/SSTP\ Connect/config.json certificate.p12

For password logins, use `VPN_PASSWORD` and leave out the file.

## If it does not connect

Open the tab **Log**. For a refused login, the reason is in the NPS event log (event 6273).

| Message | What to do |
| --- | --- |
| `the login server certificate ... is not trusted` | Choose your internal root CA under **Internal root CA**, or install it in the *System* keychain. The login keychain is not enough, because the connection runs as root. |
| The same message, although the root CA is in the System keychain | macOS refuses server certificates that are valid for more than 825 days or have no DNS name (SAN). Choose the root CA file in the app, then it checks the certificate itself. |
| `no login server name is set` | Enter the name shown in the message under **Server names**, if it is your NPS. |
| `the server closed the connection during login` | The server offers no EAP, or not this login type. Check the RRAS authentication methods and the NPS policy. |
| `access to the Keychain was refused` | Connect again and choose **Always Allow** when macOS asks. |
| `the login server does not support Extended Master Secret` | Install the current updates on the NPS. |
| Connected, but internal names do not resolve | Add the domain under **Internal domains**. `nslookup` and `dig` ignore these settings, use `ping` or `dscacheutil -q host -a name <name>`. |
| Names still go to the VPN after a crash | Connect and disconnect once, or delete the files in `/etc/resolver` that start with `# created by SSTP Connect`. |

## Limits

- IPv4 only. IPv6 routes and DNS servers in the profile are skipped.
- No Always On, no trusted network detection and no device tunnel (Windows only, IKEv2).
- While it reconnects, routes and DNS are removed, so traffic goes out over the normal network.
- With **Send all traffic through the VPN**, IPv6 traffic stays outside, and only the internal domains use the DNS servers of the VPN.

## Security

- The certificates of the VPN server and of the NPS are always checked. There is no switch to turn this off.
- Crypto binding ties the login to the TLS connection, so nobody in between can take it over.
- A failed first login is not repeated, so a wrong password cannot lock the account.
- The private key of the certificate is in your login keychain and marked as not exportable. The part
  that runs as root never gets it: it asks the app for each signature. This protects against copying a
  file, but not against somebody who controls your Mac while you are logged in.
- The VPN password is only saved if you turn it on, and then in the Keychain. The password of the `.p12`
  file is never saved.
- The other settings are in `~/Library/Application Support/SSTP Connect`, readable only for you.
- There is no local web server. The app and its parts talk over pipes and a private socket.
- Only the part that creates the interface and the connection runs as root. It is started from the
  app bundle, so whoever can change the app in `/Applications` could get root rights at the next connect.
- Updates are signed. The app contains the public key and refuses everything else, also an old release
  under a new number. Whoever has the private key or can change the workflows and secrets of the
  repository can publish an update, so protect the GitHub account with two factors.
- Use a separate certificate for the Mac, so that you can revoke it on its own.
- `.gitignore` keeps certificates, keys and XML profiles out of the repository.

## Development

    make            # list of all commands
    make test       # automated tests, about half a minute
    make test-slow  # also the detection of a dead server, about 2 minutes
    make test-root  # real interface, routes and DNS of this Mac, asks for your password
    make fuzz       # random data for the parsers
    make zip        # app as a zip in dist/

### Releases

Once, to set it up:

1. `make update-key` creates the key that signs releases. The private half goes to
   `~/.sstp-connect-update-key.pem`. Keep a copy in your password manager: without it, installed apps
   accept no more updates. Commit the public half, `source/update_key.pub`.
2. Create the repository on GitHub and push. If it is not `eliasthecactus/sstp-connect`, change the name
   in `Makefile`, `install.sh` and this file.
3. `gh secret set UPDATE_KEY < ~/.sstp-connect-update-key.pem`

For every release:

1. Set `VERSION` in the `Makefile` and describe the changes in `CHANGELOG.md`. Commit.
2. `git tag v0.3.0 && git push origin main v0.3.0`

The workflow `release.yml` then tests, builds, signs and publishes. It stops if the tag, the `Makefile`
and the changelog do not agree. `test.yml` runs the tests on macOS and Linux for every push to `main`
and every pull request.

### Practice server

To try the app without a real VPN, run `make test-server`. It writes a matching XML, a certificate
and a root CA to `build/test-server`. Load them in the app and connect.

### How it is built

The window is written in Swift, the VPN in Go. The app starts `sstpconnect agent` as the same user, and
the agent starts `sstpconnect helper` as root. When the app ends, the agent and the helper disconnect
and clean up.

| File in `app/` | Contents |
| --- | --- |
| `App.swift`, `ContentView.swift` | Window, menus, icon in the menu bar |
| `Model.swift` | State and actions of the window |
| `Agent.swift` | Talks to the agent |
| `Keychain.swift` | Certificates, signatures and password in the Keychain |
| `tests/main.swift` | Tests of the Keychain code |

| File in `source/` | Contents |
| --- | --- |
| `main.go` | Start as agent, as root helper or from the command line |
| `agent.go` | Requests of the app, settings file, start of the helper |
| `signer.go` | Signatures with a key that stays in the Keychain |
| `config.go` | Settings, checks, import of the XML |
| `creds.go` | `.p12` file, checks of the NPS certificate |
| `sstp.go` | SSTP over TLS, crypto binding ([MS-SSTP]) |
| `session.go` | PPP (LCP and IPCP), keep-alive, reconnect |
| `eap.go`, `mschap.go` | EAP-TLS, PEAP version 0 ([MS-PEAP]), MS-CHAPv2 |
| `update.go`, `update_key.pub` | Updates from GitHub releases, public key |
| `os_darwin.go` | Interface (utun), routes and DNS on macOS |
| `os_linux.go` | Only so that the tests also run on Linux |
| `server_test.go` | Test server that behaves like RRAS with NPS |

### What is tested

`make test` runs the real client against the test server: all three login types, with SHA-1 and
SHA-256 crypto binding and different fragment sizes, refused logins, forged and untrusted servers,
reconnecting, logins with a key that stays in the Keychain, and updates from a fake GitHub with
changed and unsigned files. The Keychain code is tested with a temporary keychain.

The test server is written from the Microsoft specifications.
It can therefore contain the same misunderstanding as the client. Only a real server shows that.

[MS-SSTP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/c50ed240-56f3-4309-8e0c-1644898f0ea8
[MS-PEAP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-peap/5308642b-90c9-4cc4-beec-fb367325c0f9
