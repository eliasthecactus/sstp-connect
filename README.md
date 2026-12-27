<p align="center">
  <img src="docs/icon.png" width="128" alt="">
</p>

<h1 align="center">SSTP Connect</h1>

<p align="center">
  A native SSTP VPN client for macOS and Linux that works with Microsoft RRAS and NPS.<br>
  Load your Intune profile, choose your certificate, connect.<br>
  On Linux, the settings are <a href="#linux">in the terminal</a>.
</p>

<p align="center">
  <a href="https://github.com/eliasthecactus/sstp-connect/releases/latest"><img src="https://img.shields.io/github/v/release/eliasthecactus/sstp-connect?label=release" alt="Latest release"></a>
  <a href="https://github.com/eliasthecactus/sstp-connect/actions/workflows/test.yml"><img src="https://github.com/eliasthecactus/sstp-connect/actions/workflows/test.yml/badge.svg?branch=main" alt="Tests"></a>
  <img src="https://img.shields.io/badge/macOS-13%2B-blue" alt="macOS 13 or later">
  <img src="https://img.shields.io/badge/Linux-systemd-blue" alt="Linux with systemd">
  <img src="https://img.shields.io/badge/arm64%20and%20x86--64-lightgrey" alt="arm64 and x86-64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/panel-dark.png">
    <img src="docs/panel-light.png" width="360" alt="The panel in the menu bar while the VPN is connected">
  </picture>
  &nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/network-dark.png">
    <img src="docs/network-light.png" width="400" alt="The network settings with routes and DNS">
  </picture>
</p>

Many companies run their Windows VPN over **SSTP**, because it uses HTTPS on port 443 and passes almost
every firewall. macOS has no client for it. SSTP Connect is a small app that fills this gap. It needs no
`pppd`, no kernel extension and no virtual machine.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [First connection](#first-connection)
- [Everyday use](#everyday-use)
- [Settings](#settings)
- [If it does not connect](#if-it-does-not-connect)
- [Security](#security)
- [Limits](#limits)
- [Command line](#command-line)
- [Linux](#linux)
- [How it works](#how-it-works)
- [Development](#development)
- [License](#license)

## Features

| Feature | What it does |
| --- | --- |
| **Reads your Intune profile** | Takes server, login type, routes and DNS from the ProfileXML of the user tunnel. You can also fill in everything by hand. |
| **Three login types** | EAP-TLS, PEAP with EAP-TLS, and PEAP with MS-CHAPv2. |
| **Keychain** | The private key of your certificate lives in the macOS Keychain and cannot be exported from there. |
| **Routes and DNS** | Only company traffic goes through the VPN, or everything. Internal domains use the internal DNS servers, and each domain can have its own, like with NRPT on Windows. |
| **No password to connect** | macOS asks for the administrator password once. After that, one click is enough. |
| **Reconnects** | Notices a lost connection, also after sleep or in another network, and connects again by itself. |
| **Cleans up** | Removes its routes and DNS settings when you disconnect or quit. |
| **Menu bar app** | One click on the shield shows the state and connects. No window, no icon in the Dock, and it can open at login. |
| **Signed updates** | Finds new releases on GitHub and installs them with one click. |

## Requirements

**On the Mac**

- macOS 13 or later, Apple silicon or Intel
- An administrator password for the first connection and after an update, because only administrators can install
  the helper that creates the network interface

**On the server side**

- Windows Server with RRAS and SSTP, reachable on TCP port 443 (or another port that you add to the server name)
- NPS, or another RADIUS server, that offers one of the three login types
- TLS 1.2 with Extended Master Secret, which current Windows updates include
- IPv4 addresses for the clients

**For a login with certificate**

- Your certificate with its private key as a `.p12` or `.pfx` file, or already in your Keychain
- The purpose *Client Authentication*, and your user name (UPN) in the certificate

## Install

### With the script

Paste this into the terminal, on macOS or Linux. Run it again to update.

```bash
curl -fsSL https://raw.githubusercontent.com/eliasthecactus/sstp-connect/main/install.sh | sh
```

| | Installs to | Open it with | Other folder |
| --- | --- | --- | --- |
| **macOS** | `/Applications` | **SSTP Connect** in the applications folder | `APP_DIR=~/Applications` in front of `sh` |
| **Linux** | `~/.local/bin` | `sstpconnect`, or **SSTP Connect** in the menu | `BIN_DIR=~/bin` in front of `sh` |

[The script](install.sh) checks the signature of the release and changes nothing if it is wrong. On Linux, run it
without `sudo`. What Linux needs is under [Linux](#linux).

### By hand on macOS

1. Download `SSTP-Connect-<version>.zip` from the [latest release](https://github.com/eliasthecactus/sstp-connect/releases/latest) and open it.
2. Move **SSTP Connect** to your applications folder.
3. The app is not signed with an Apple Developer ID, so macOS blocks it after a download in the browser.
   Allow it once:

   ```bash
   xattr -dr com.apple.quarantine "/Applications/SSTP Connect.app"
   ```

### By hand on Linux

1. Download `sstpconnect-<version>-linux-amd64.tar.gz` from the
   [latest release](https://github.com/eliasthecactus/sstp-connect/releases/latest). For an ARM processor, take
   `arm64`, also in the commands below.
2. Unpack it in the folder of the download:

   ```bash
   tar -xzf sstpconnect-*-linux-amd64.tar.gz
   ```

3. Copy the program:

   ```bash
   install -D sstpconnect-*-linux-amd64/sstpconnect ~/.local/bin/sstpconnect
   ```

4. Open the settings:

   ```bash
   ~/.local/bin/sstpconnect
   ```

If `sstpconnect` alone is not found, log in again, or add `~/.local/bin` to your `PATH`. Only the script adds the
entry in the menu.

<details>
<summary>Check the signature of a download yourself</summary>

```bash
curl -fsSLO https://github.com/eliasthecactus/sstp-connect/releases/download/v0.5.1/SSTP-Connect-0.5.1.zip
curl -fsSLO https://github.com/eliasthecactus/sstp-connect/releases/download/v0.5.1/SSTP-Connect-0.5.1.zip.sig
curl -fsSLO https://raw.githubusercontent.com/eliasthecactus/sstp-connect/main/source/update_key.pub
openssl dgst -sha256 -verify update_key.pub -signature SSTP-Connect-0.5.1.zip.sig SSTP-Connect-0.5.1.zip
```

The answer must be `Verified OK`. For Linux, use the name of the `.tar.gz` file instead.

</details>

### From the source

You need Go 1.26 or later, and on macOS also Xcode or its command line tools.

```bash
git clone https://github.com/eliasthecactus/sstp-connect.git
cd sstp-connect
```

On macOS, this builds the app and copies it to `/Applications`:

```bash
make install
```

On Linux, this builds the packages in `dist`. Install yours as described under [By hand on Linux](#by-hand-on-linux):

```bash
make linux
cd dist
```

### Uninstall on macOS

Quit the app, then remove its helper and the app:

```bash
sudo "/Applications/SSTP Connect.app/Contents/MacOS/sstpconnect" uninstall
```

```bash
rm -rf "/Applications/SSTP Connect.app" ~/Library/"Application Support"/"SSTP Connect"
```

Your certificate stays in the Keychain. To remove it, open **Keychain Access**, delete it under
**My Certificates**, and delete the entry *SSTP Connect* under **Passwords** if there is one.

### Uninstall on Linux

Disconnect and remove the helper and the service. This asks for your password:

```bash
sstpconnect uninstall
```

Then remove the program, its menu entry and icon:

```bash
rm -rf ~/.local/bin/sstpconnect ~/.local/share/sstpconnect ~/.local/share/applications/sstpconnect.desktop ~/.local/share/icons/hicolor/256x256/apps/sstpconnect.png
```

Your settings and certificates stay in `~/.config/sstpconnect`. Delete this folder too if you do not need them
anymore, and the entries of *SSTP Connect* in your keyring.

## First connection

### 1. Get the profile

You need the XML of the **user tunnel**. The device tunnel uses IKEv2 and works only on Windows.

- **From Intune:** open the configuration profile of the VPN. If it is a *custom* profile, it has a setting
  with the OMA-URI `./User/Vendor/MSFT/VPNv2/<name>/ProfileXML`. Its value is the XML that you need.
  Microsoft describes the format in the [VPNv2 CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/vpnv2-csp).
- **From a Windows PC with the VPN:** this saves only the login part, the
  [EAP configuration](https://learn.microsoft.com/en-us/windows/client-management/mdm/eap-configuration).
  Fill in the server, routes and DNS by hand.

  ```powershell
  (Get-VpnConnection -Name "Your VPN").EapConfigXmlStream.InnerXml | Out-File eap.xml -Encoding utf8
  Get-VpnConnection -Name "Your VPN" | Select-Object ServerAddress, SplitTunneling, Routes
  Get-DnsClientNrptPolicy
  ```

- **Without any XML:** ask your administrator for the values in the table [Settings](#settings).

### 2. Get your certificate

You can skip this for a login with user name and password.

- **From Windows:** open `certmgr.msc`, go to **Personal**, then **Certificates**. Right-click your certificate,
  choose **All Tasks**, then **Export**, and export it **with the private key** as `.pfx`.
- **If Windows does not offer the private key:** it is locked to that PC. Ask your administrator for a
  separate certificate for the Mac. That is the better way anyway, because it can be revoked on its own.

### 3. Set up the app

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/login-dark.png">
    <img src="docs/login-light.png" width="420" alt="The login settings">
  </picture>
</p>

1. Open **SSTP Connect**. The first time, it shows its settings. Later, click the shield in the menu bar and
   then **Settings**. Click **Load Intune Profile**. The app fills in the fields and tells you what it had to skip.
2. Click **Import .p12** and enter the password of the file. The key moves to your Keychain. You need the
   password only this once, and you can delete the file afterwards.
3. If your company has its own root CA that the Mac does not know, choose its certificate under
   **Internal root CA**.

### 4. Connect

Click **Connect**. The first time, macOS asks for an administrator password to install the helper, see
[What runs as root](#what-runs-as-root). Then the shield turns green. To check the connection, open an internal
page, or run `ping` with the name of an internal server.

## Everyday use

- **Click the shield in the menu bar** to see the state, connect or disconnect. A click anywhere else closes the
  panel. The connection stays up, also when you close the settings.
- **If you do not see the shield,** there is probably no space for it in the menu bar, for example next to the
  notch. Open the app again to get to its window.
- **Quit** disconnects first. The same happens if the app crashes.
- **After sleep or a change of the network,** the app checks the connection and notices within about 10 seconds
  if it is lost. If the server stops answering for another reason, it takes about 50 seconds. The app then tries
  again after 2 seconds, and waits longer each time, up to a minute, or until there is a network again.
- **If the VPN ends for good** or cannot connect while you use another app, you get a notification.
- **To connect by itself,** turn on **Open at login** and **Connect when the app opens** in the tab **General**
  of the settings.
- **If you approve logins on a phone (MFA),** you have up to two minutes, if the server waits that long.
- **Settings are locked while you are connected.** Disconnect to change them.

| Shield in the menu bar | Meaning |
| --- | --- |
| Outline | Disconnected |
| Outline with an exclamation mark | Disconnected after an error, the panel shows it |
| Two arrows in a circle | Connecting or reconnecting |
| Filled | Connected |

| Shortcut in the settings | Action |
| --- | --- |
| <kbd>⌘</kbd> <kbd>K</kbd> | Connect or disconnect |
| <kbd>⌘</kbd> <kbd>O</kbd> | Load an Intune profile |
| <kbd>⌘</kbd> <kbd>Q</kbd> | Disconnect and quit |

### Updates

When it opens, and then once a day, the app asks GitHub for the newest release. If there is one, an **Update** button appears.
Nothing is installed without your click, and not while you are connected. The app then opens again in the
new version, with all your settings.

> [!NOTE]
> After an update, macOS asks once more for two things: the administrator password, to update the helper, and
> whether SSTP Connect may use the key in your Keychain. For the second one, enter your Mac password and choose
> **Always Allow**. The app is not signed with an Apple Developer ID, so every version is a new program for macOS.

## Settings

### Login

| Field | What to enter | In the ProfileXML |
| --- | --- | --- |
| VPN server | Public name of the VPN server, for example `vpn.example.com`. Another port works too: `vpn.example.com:8443` | `Servers` (the first one) |
| Login | See the next table | `EapHostConfig` |
| Certificate | Your certificate from the Keychain. The list shows only certificates that are allowed for logins | |
| User name | Leave it empty to take the UPN, or else the e-mail address, from the certificate. Required for password logins | |
| Password | Only for password logins. Saved in the Keychain if you turn that on | |
| Server names | Name in the certificate of the NPS, not of the VPN server. Regular expressions work like on Windows | `ServerNames` |
| Root CA thumbprints | SHA-1 thumbprint of the CA that the NPS certificate must come from. Optional if you enter a server name | `TrustedRootCA` |
| Require crypto binding | Refuses a PEAP login that somebody could intercept. Leave it on. Only for servers that do not support it; NPS does | `RequireCryptoBinding` |
| Internal root CA | Certificate of your own root CA as `.cer`, `.crt`, `.pem` or `.der`. Only needed if the Mac does not trust it | |

| Login in the app | EAP types in the XML |
| --- | --- |
| Certificate (EAP-TLS) | 13 |
| Certificate inside PEAP | 25 with 13 inside |
| User name and password | 25 with 26 inside |

### Network

| Field | What to enter | In the ProfileXML |
| --- | --- | --- |
| Send all traffic through the VPN | Off: only the routes below. On: everything | `RoutingPolicyType` |
| Through the VPN | Networks behind the VPN, for example `10.0.0.0/8` | `Route` |
| Also the network of the assigned address | Adds the /8, /16 or /24 network that belongs to your VPN address, like Windows does | `DisableClassBasedDefaultRoute` (reversed) |
| Not through the VPN | Exceptions from the routes above | `Route` with `ExclusionRoute` |
| Internal domains | Names that the internal DNS servers answer, for example `corp.example.com` | `DomainNameInformation`, `DnsSuffix` |
| DNS servers | Servers for these domains. Leave it empty to use the ones from the VPN server | `DnsServers` |
| Domains for short names | macOS adds these domains to names without a dot, so `intranet` finds `intranet.corp.example.com`. They are also internal domains | `DnsSuffix` |
| Domains with other DNS servers | A domain and its own DNS servers, see below | `DomainNameInformation` with different `DnsServers` |
| Proxy while connected | `proxy.example.com:8080`, or the address of a PAC file. The whole Mac uses it until you disconnect | `Proxy` |

Fields for several values take one per line. You can also separate them with a comma.

If this Mac has an HTTPS proxy in the System Settings, the app reaches the VPN server through it, and tries
without it if that does not work. A PAC file and a proxy with a password are not supported for this.

### DNS servers per domain

This works like the rules in the Name Resolution Policy Table (NRPT) of Windows. An example:

| Entry | Names | Go to |
| --- | --- | --- |
| Internal domains: `corp.example.com` | `intranet.corp.example.com` | The DNS servers of the VPN |
| Domains with other DNS servers: `lab.corp.example.com` with `10.9.0.53` | `server.lab.corp.example.com` | `10.9.0.53` |
| No entry | `www.example.org` | The normal DNS servers of your Mac |

- A domain includes all names below it. If several domains fit a name, the longest one counts.
- If the rules in your Intune profile have different servers, the app creates these entries by itself.
- The DNS servers must be in a network that goes through the VPN, or be reachable without it.
- macOS asks the second server only if the first one does not answer, and uses at most three per domain.

## If it does not connect

Open the tab **Log** first. If the server refused the login, only the server knows why: look at the event log
of the NPS, event 6273.

| Message | What to do |
| --- | --- |
| `cannot reach ...` | Check the server name and your internet connection. |
| `... does not answer as an SSTP server` | The address answers, but not with SSTP. Check the name, and whether SSTP is turned on in RRAS. A proxy or firewall in between can also be the reason. |
| `the login server certificate ... is not trusted` | Choose your **Internal root CA**, or install it in the *System* keychain. The login keychain is not enough, because the connection runs as root. |
| The same message, although the root CA is in the System keychain | macOS refuses server certificates that are valid for more than 825 days or have no DNS name (SAN). Choose the root CA in the app, then it checks the certificate itself. |
| `no login server name is set` | The message contains the name of the server. If that is your NPS, enter it under **Server names**. |
| `the login server is ..., but only ... is allowed` | The name of the NPS has changed, or the profile is old. Ask your administrator before you change **Server names**. |
| `the server closed the connection during login` | The server offers no EAP, or not this login type. Check the authentication methods in RRAS and the network policy in NPS. |
| `the server rejected the login` | Look for event 6273 on the NPS. Common reasons: no policy fits, the account is not in the right group, or the certificate does not belong to an account. |
| `the certificate contains no user name (UPN)` | Enter your **User name** by hand, for example `name@example.com`. |
| `this certificate is not meant for logins` | The certificate lacks the purpose *Client Authentication*. You need another one. |
| `access to the Keychain was refused` | Connect again and choose **Always Allow** when macOS asks. |
| `macOS does not start the helper` | Open the System Settings, **General**, **Login Items & Extensions**, and allow SSTP Connect to run in the background. |
| `... does not go through the VPN, because your own network or another VPN already uses it` | Disconnect the other VPN. If it is your own network, for example at home, it has the same addresses as the company. Use another network, or change the addresses of your router. |
| `the login server does not support Extended Master Secret` | Install the current Windows updates on the NPS. |
| `the login server sent no crypto binding` | An NPS always sends it. If your server is another one and your administrator confirms that it cannot do this, turn off **Require crypto binding**. |
| `PEAP crypto binding check failed` | Somebody may be intercepting the login, for example a firewall that opens TLS. Do not work around it. |
| Connected, but internal names do not resolve | Add the domain under **Internal domains**. `nslookup` and `dig` ignore these settings, so test with `ping` or `dscacheutil -q host -a name <name>`. |
| Connected, but a server does not answer | Its network is probably missing under **Through the VPN**. `route -n get <address>` must show an interface that starts with `utun`. |

Still stuck? [Open an issue](https://github.com/eliasthecactus/sstp-connect/issues) with the message and the
log. The log contains no passwords, but it does contain your user name, server names and addresses. This
page is public, so replace them first.

## Security

### Where your secrets are

| What | Where | Who can read it |
| --- | --- | --- |
| Private key of the certificate | Login keychain, marked as not exportable | Nobody. The app can only use it to sign |
| Password of the `.p12` file | Nowhere. It is used once for the import | |
| VPN password | Only in memory, or in the login keychain if you turn that on | The app, after macOS has allowed it |
| Other settings | `~/Library/Application Support/SSTP Connect/config.json` | Only your user |

This protects you if somebody copies your files. It does not protect you from somebody who controls your Mac
while you are logged in.

### What protects the connection

- The certificates of the VPN server and of the NPS are always checked. There is no switch to turn this off.
- Crypto binding ties the login to the TLS connection, so nobody in between can take it over. A PEAP server
  that does not send it is refused, unless you turn that off.
- A failed first login is not repeated, so a wrong password cannot lock your account.
- Revocation lists (CRL and OCSP) are not checked.

### What runs as root

Only the helper that creates the interface and holds the connection. An administrator installs it once, with the
first connection. After that, macOS starts it when you connect, and it ends when you disconnect. It gets the
settings over a private socket and never sees your private key: it asks the app for each signature.

- The helper is a copy that only root can change. Changing the app in `/Applications` is not enough to get root
  rights. Whoever can change the app **before** you enter the password for the installation could get them.
- Only the user who installed it can open its socket, no other user of the Mac.
- It accepts nothing but the settings of a connection, and checks them again. It runs no commands that are given
  to it.
- **The price of connecting without a password:** every program that runs as your user can also start a VPN
  connection, with its own server, routes and DNS. If you do not want that, remove the helper in the tab
  **General** after use. macOS then asks for the password again at the next connection.

### Updates

Every release is signed. The app contains the public key and refuses everything else, also an old release
under a new number. The private key is a secret of this repository. Whoever controls the repository can
publish an update.

### What the app sends

The app talks to your VPN server and to GitHub, nobody else. GitHub sees your IP address and the program name
`sstp-connect` when the app looks for an update, which is once a day. There are no statistics and no tracking.

## Limits

- IPv4 only. IPv6 routes and DNS servers in the profile are skipped.
- No real Always On, no trusted network detection and no device tunnel.
- **While it reconnects, routes and DNS are removed, so traffic goes out over the normal network.** Do not rely
  on the app as a kill switch.
- DNS exceptions, which are NRPT rules without a server, are skipped. The app tells you when it loads the profile.
- With **Send all traffic through the VPN**, IPv6 traffic stays outside, and only the internal domains use the
  DNS servers of the VPN.
- The login uses TLS 1.2. An NPS that accepts only TLS 1.3 does not work.
- One connection and one set of settings at a time.

## Command line

Linux has [more commands](#commands). On the Mac, the VPN part also works without the window, for example over SSH. It uses the settings of the app, but needs
the certificate as a file, because root cannot use your Keychain.

```bash
cd "/Applications/SSTP Connect.app/Contents/MacOS"
sudo ./sstpconnect connect ~/Library/"Application Support"/"SSTP Connect"/config.json ~/certificate.p12
```

For password logins, leave out the file. The program asks for the password, and <kbd>Ctrl</kbd> <kbd>C</kbd>
disconnects. For scripts, there are the variables `P12_PASSWORD` and `VPN_PASSWORD`. Do not type them in front of
the command, because that ends up in the history of your shell.

<details>
<summary>Write the settings file by hand</summary>

```json
{
  "server": "vpn.example.com",
  "method": "peap-tls",
  "username": "",
  "serverNames": ["nps.example.com"],
  "rootThumbprints": [],
  "routes": ["10.0.0.0/8"],
  "exclude": [],
  "fullTunnel": false,
  "classRoute": false,
  "dnsServers": [],
  "dnsSuffixes": ["corp.example.com"],
  "dnsRules": [{ "domain": "lab.corp.example.com", "servers": ["10.9.0.53"] }],
  "searchDomains": ["corp.example.com"],
  "proxy": "",
  "requireBinding": true
}
```

`method` is `tls`, `peap-tls` or `peap-mschapv2`.

</details>

| Command | Action |
| --- | --- |
| `sstpconnect import <profile> [root CA]` | Print the settings from an Intune profile |
| `sstpconnect connect <settings> [certificate]` | Connect, needs `sudo` |
| `sstpconnect uninstall` | Remove the helper, needs `sudo` |
| `sstpconnect update` | Install the latest release |
| `sstpconnect version` | Show the version |

## Linux

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/linux-login-dark.png">
    <img src="docs/linux-login-light.png" width="420" alt="The login settings in the terminal">
  </picture>
  &nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/linux-network-dark.png">
    <img src="docs/linux-network-light.png" width="420" alt="Routes and DNS in the terminal while the VPN is connected">
  </picture>
</p>

On Linux, SSTP Connect has the same functions as on the Mac, but its window is in the terminal. It also works over SSH.

You need systemd, `ip` (package `iproute2`), and `systemd-resolved` for the internal names. All of them are there on
current Ubuntu and Fedora.

### Install it

```bash
curl -fsSL https://raw.githubusercontent.com/eliasthecactus/sstp-connect/main/install.sh | sh
```

It installs to `~/.local/bin`, without administrator rights, and adds **SSTP Connect** to the menu of your desktop.
There are also commands to install it [by hand](#by-hand-on-linux), [from the source](#from-the-source), and to
[uninstall](#uninstall-on-linux) it.

### Connect the first time

1. Run `sstpconnect`, or open **SSTP Connect** from the menu.
2. Press <kbd>Ctrl</kbd> <kbd>O</kbd> and choose your Intune profile. You can also drop a file on the terminal.
3. Go to **Import .p12…** with <kbd>Tab</kbd> or the mouse and choose your certificate.
4. If your computer does not trust the root CA of your company yet, choose it under **Internal root CA**.
5. Press <kbd>Ctrl</kbd> <kbd>K</kbd> to connect. The first time, `sudo` asks for your password to install the helper.

The VPN stays connected when you close the window or the terminal.

| Key | Action |
| --- | --- |
| <kbd>Ctrl</kbd> <kbd>K</kbd> | Connect or disconnect |
| <kbd>Ctrl</kbd> <kbd>O</kbd> | Load an Intune profile |
| <kbd>Ctrl</kbd> <kbd>T</kbd>, or <kbd>F2</kbd> to <kbd>F5</kbd> | Change the tab |
| <kbd>Tab</kbd>, <kbd>↑</kbd> and <kbd>↓</kbd> | Change the field |
| <kbd>Enter</kbd> | Press a button, or start a new line in a list |
| <kbd>Ctrl</kbd> <kbd>Q</kbd> | Close the window |

### Commands

| Command | Action |
| --- | --- |
| `sstpconnect` | Open the settings |
| `sstpconnect up` | Connect with the saved settings |
| `sstpconnect down` | Disconnect |
| `sstpconnect status` | Show the state. For scripts: the exit code is 0 only while connected |
| `sstpconnect log` | Show the last messages |
| `sstpconnect certificate <file.p12>` | Import a certificate and use it |
| `sstpconnect uninstall` | Remove the helper and the service |

### What is different from the Mac

- **There is no icon in the menu bar.** You get a notification if the connection ends for good while the window is
  closed.
- **Programs that run as your user can read the private key** while your keyring is unlocked, because the keyrings
  of Linux have no keys that cannot be exported. The key is in GNOME Keyring, KWallet or another keyring with the
  Secret Service.
- **Without a keyring**, for example on a server, the key stays in a `.p12` file that is encrypted with your
  password. You type the password for each connection, so it cannot connect by itself.
- **The proxy** is set only on GNOME and desktops that use its settings (Cinnamon, Budgie, Unity, Pantheon).
  Elsewhere, the window shows it as a warning.
- **Internal names need `systemd-resolved`.** Without it, the connection works, but only with IP addresses. If the
  window says that `/etc/resolv.conf` does not point to it, this changes it:

  ```bash
  sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
  ```

### What it changes on your computer

| Where | What | When |
| --- | --- | --- |
| `sstp0` interface, routes, settings of `systemd-resolved` | The connection | While connected |
| `/usr/local/libexec/sstpconnect-helper` | The helper, only root can change it | Until `sstpconnect uninstall` |
| `/etc/systemd/system/sstpconnect-<user>*` | Lets systemd start the helper for this user | Until `sstpconnect uninstall` |
| `~/.config/systemd/user/sstpconnect.service` | The service that holds the connection | Until `sstpconnect uninstall` |
| `~/.config/sstpconnect` | Settings and certificates | Stays |
| Your keyring | Private key, password if you want | Stays |
| `~/.local/bin/sstpconnect`, `~/.local/share` | The program, its menu entry, icon and licenses | Stays |

### Without the service

One command is enough where there is no systemd for your user, for example in a container. It needs root, stays in the
terminal, and <kbd>Ctrl</kbd> <kbd>C</kbd> disconnects:

```bash
sstpconnect import profile.xml root-ca.pem > config.json
sudo ~/.local/bin/sstpconnect connect config.json certificate.p12
```

After a crash of this command, routes for networks outside the VPN stay until the next connection. To reach the VPN
server through a proxy, set `https_proxy` and keep it with `sudo --preserve-env=https_proxy`.

## How it works

The window is written in Swift, the VPN in Go. Three programs share the work, so that as little as possible
runs as root:

```mermaid
flowchart TB
    subgraph mac [Your Mac]
        key[("Keychain")]
        app["<b>App</b><br>menu bar and settings"]
        agent["<b>Agent</b><br>settings and updates"]
        helper["<b>Helper</b><br>runs as root"]
        net["utun interface, routes, DNS"]
    end
    app <-- signatures --> key
    app <-- pipes --> agent
    agent <-- private socket --> helper
    helper --> net
    helper <== "SSTP over TLS, port 443" ==> rras["<b>RRAS</b><br>VPN server"]
    rras <-- RADIUS --> nps["<b>NPS</b><br>login server"]
```

When the app ends, its pipe to the agent closes. The agent then closes the socket, and the helper
disconnects and cleans up. That is why nothing stays behind, even after a crash of the app. If the helper itself
crashes, macOS removes the interface, its routes and the DNS settings.

On Linux, a service of your user does the work of the app and the agent. It holds the connection and signs with the key
from your keyring, and the window and the commands talk to it. The helper is the same, started by systemd.

This is a login with a certificate inside PEAP:

```mermaid
sequenceDiagram
    participant K as App and Keychain
    participant H as Helper
    participant R as RRAS
    participant N as NPS
    H->>R: TLS connection, start SSTP
    H->>R: PPP: agree on EAP as login
    R->>N: Passes the login on
    H->>N: Outer TLS tunnel, check the NPS certificate
    H->>N: Inner TLS login with your certificate
    H->>K: Please sign this
    K-->>H: Signature
    N-->>H: Login accepted, crypto binding
    H->>R: Proof that login and TLS belong together
    R-->>H: IP address and DNS servers
    Note over H: Create interface, routes and DNS
```

### What it changes on your Mac

| Where | What | When |
| --- | --- | --- |
| `utun` interface and routes | The connection | While connected |
| Network settings of the running system (`scutil`) | DNS servers for the internal domains, short names, proxy | While connected |
| `/Library/PrivilegedHelperTools/local.sstpconnect.helper` | The helper | Stays |
| `/Library/LaunchDaemons/local.sstpconnect.helper.<user>.plist` | Lets macOS start the helper for this user | Stays |
| `~/Library/Application Support/SSTP Connect` | Settings | Stays |
| Login keychain | Certificate, private key, password if you want | Stays |

## Development

```bash
make            # list of all commands
make app        # build dist/SSTP Connect.app
make linux      # build the program for Linux
make test       # automated tests, about half a minute
make test-slow  # also the detection of a dead server, about 2 minutes
make test-root  # real interface, routes and DNS of this computer, asks for your password
make fuzz       # random data for the parsers
```

[test.yml](.github/workflows/test.yml) runs the tests on macOS and Linux for every push to `main` and every
pull request.

### Practice server

You can try the app without a real VPN:

```bash
make test-server
```

This starts a server on your Mac that behaves like RRAS with NPS. It writes a matching profile, a certificate
and a root CA to `build/test-server`. Load them in the app and connect.

### What is tested

- The real client against the practice server: all three login types, SHA-1 and SHA-256 crypto binding,
  different packet sizes, refused logins, forged and untrusted servers, reconnecting.
- Logins with a key that stays in the Keychain, and the Keychain code itself with a temporary keychain.
- Real network interface, routes, DNS and proxy on macOS, and the installation of the helper.
- Real network interface, routes and DNS on Linux with `systemd-resolved`, and the installation of the helper.
- The window for the terminal, with keys on a simulated screen. The service with and without a keyring.
- Routes of other networks and VPNs, which must survive a connection.
- Updates and the install script with changed, unsigned and relabelled releases.

The practice server is written from the Microsoft specifications [MS-SSTP] and [MS-PEAP]. The app also works
with a real RRAS and NPS server. Does something not work with yours? Please
[open an issue](https://github.com/eliasthecactus/sstp-connect/issues).

### Files

<details>
<summary>Window, in <code>app/</code></summary>

| File | Contents |
| --- | --- |
| `App.swift`, `ContentView.swift` | Icon and panel in the menu bar, settings window |
| `Model.swift` | State and actions of the window |
| `Agent.swift` | Talks to the agent |
| `System.swift` | Network changes, notifications, opening at login |
| `Keychain.swift` | Certificates, signatures and password in the Keychain |
| `tests/main.swift` | Tests of the Keychain code |

</details>

<details>
<summary>VPN, in <code>source/</code></summary>

| File | Contents |
| --- | --- |
| `main.go` | Start as agent, as root helper or from the command line |
| `agent.go` | Requests of the app, settings file, connection to the helper |
| `helper.go`, `helper_darwin.go`, `helper_linux.go` | Installs and starts the part that runs as root |
| `signer.go` | Signatures with a key that stays in the Keychain |
| `config.go` | Settings, checks, import of the XML |
| `creds.go` | `.p12` file, checks of the NPS certificate |
| `sstp.go` | SSTP over TLS, crypto binding |
| `session.go` | PPP (LCP and IPCP), keep-alive, reconnect |
| `eap.go`, `mschap.go` | EAP-TLS, PEAP version 0, MS-CHAPv2 |
| `update.go`, `update_darwin.go`, `update_linux.go`, `update_key.pub` | Updates from GitHub releases, public key |
| `os.go` | Routes and lock, the same on both systems |
| `os_darwin.go` | Interface, routes and DNS on macOS |
| `os_linux.go` | Interface, routes and DNS on Linux |
| `dns.go` | Different DNS servers per domain on Linux |
| `service_linux.go`, `client_linux.go` | The background service on Linux, and the commands that use it |
| `tui_linux.go` | The window in the terminal |
| `keyring_linux.go` | Certificates, signatures and password on Linux |
| `desktop_linux.go` | Network changes, sleep, notifications, start at login and proxy on Linux |
| `server_test.go` | The practice server |

</details>

### Publish a release

1. Set `VERSION` in the `Makefile` and describe the changes in `CHANGELOG.md`. Commit.
2. Tag the commit and push it:

   ```bash
   git tag v1.2.3 && git push origin main v1.2.3
   ```

[release.yml](.github/workflows/release.yml) then tests, builds, signs and publishes. It stops if the tag, the
`Makefile` and the changelog do not agree.

<details>
<summary>Publish releases from your own copy of this repository</summary>

1. Delete `source/update_key.pub` and run `make update-key`. It creates a new key pair. The private half goes to
   `~/.sstp-connect-update-key.pem`. Keep a copy in your password manager: without it, installed apps accept
   no more updates. Commit the public half.
2. Change the name of the repository in `Makefile`, `install.sh` and this file.
3. Save the private half as a secret:

   ```bash
   gh secret set UPDATE_KEY < ~/.sstp-connect-update-key.pem
   ```

</details>

`.gitignore` keeps certificates, keys and XML profiles out of the repository.

## License

[MIT](LICENSE): you may use, change and share SSTP Connect freely, as long as you keep the copyright notice.
There is no warranty. The included Go libraries have their own licenses, see
[third_party](source/third_party/README.md) and the `LICENSE` files in `source/vendor`.

This project has no connection to Microsoft or Apple. Windows, Intune and macOS are trademarks of their owners.

[MS-SSTP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/c50ed240-56f3-4309-8e0c-1644898f0ea8
[MS-PEAP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-peap/5308642b-90c9-4cc4-beec-fb367325c0f9
