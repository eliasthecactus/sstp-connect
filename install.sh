#!/bin/sh
# Installs SSTP Connect on macOS or Linux, or updates it to the latest release:
#
#   curl -fsSL https://raw.githubusercontent.com/eliasthecactus/sstp-connect/main/install.sh | sh
#
# Settings that can be given as environment variables:
#   APP_DIR   where to install on macOS, default /Applications
#   BIN_DIR   where to install on Linux, default ~/.local/bin
#   REPO      GitHub repository, default eliasthecactus/sstp-connect
#
# For a private copy of the repository, the script needs the GitHub command line tool (gh), signed in.
set -eu

REPO=${REPO:-eliasthecactus/sstp-connect}
APP_DIR=${APP_DIR:-/Applications}
BIN_DIR=${BIN_DIR:-$HOME/.local/bin}
WEB=${SSTP_TEST_URL:-https://github.com}
RAW=${SSTP_TEST_URL:-https://raw.githubusercontent.com}
APP="$APP_DIR/SSTP Connect.app"

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
get() { curl -fsSL --retry 2 --connect-timeout 15 "$@"; }
plist_version() { /usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$1/Contents/Info.plist" 2>/dev/null; }

# Everything is in functions, so that a download that breaks off does not run half of the script.
main() {
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' HUP INT TERM
	case "$(uname -s)" in
	Darwin) install_mac ;;
	Linux) install_linux ;;
	*) die "SSTP Connect needs macOS or Linux" ;;
	esac
}

# Sets $latest to the version of the newest release.
find_release() {
	# GitHub redirects "latest" to the page of the newest release.
	use_gh=
	if page=$(get -o /dev/null -w '%{url_effective}' "$WEB/$REPO/releases/latest" 2>/dev/null); then
		latest=${page##*/}
	elif command -v gh >/dev/null 2>&1 && latest=$(gh release view -R "$REPO" --json tagName -q .tagName 2>/dev/null); then
		use_gh=1
	else
		die "found no release of $REPO. If the repository is private, install gh and run: gh auth login"
	fi
	latest=${latest#v}
	printf '%s' "$latest" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "found no release of $REPO"
}

# Loads a file of the release into $tmp. A part of the program runs as root, so nothing is installed
# without a valid signature.
download() {
	say "Downloading SSTP Connect $latest"
	if [ -n "$use_gh" ]; then
		gh release download "v$latest" -R "$REPO" -D "$tmp" -p "$1" -p "$1.sig"
		gh api "repos/$REPO/contents/source/update_key.pub" -H "Accept: application/vnd.github.raw" >"$tmp/key.pub"
	else
		get -o "$tmp/$1" "$WEB/$REPO/releases/download/v$latest/$1" || die "the release has no file $1"
		get -o "$tmp/$1.sig" "$WEB/$REPO/releases/download/v$latest/$1.sig" || die "the release is not signed"
		get -o "$tmp/key.pub" "$RAW/$REPO/main/source/update_key.pub" || die "cannot load the update key"
	fi
	openssl dgst -sha256 -verify "$tmp/key.pub" -signature "$tmp/$1.sig" "$tmp/$1" >/dev/null 2>&1 ||
		die "the signature is wrong, nothing was installed"
}

install_linux() {
	[ -z "${SUDO_USER:-}" ] || die "run this without sudo"
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "there is no version for $(uname -m)" ;;
	esac
	for tool in curl openssl tar; do
		command -v "$tool" >/dev/null 2>&1 || die "install $tool first"
	done
	find_release

	program="$BIN_DIR/sstpconnect"
	installed=$("$program" version 2>/dev/null || true)
	if [ "$installed" = "$latest" ]; then
		say "SSTP Connect $latest is already installed."
		return
	fi
	name="sstpconnect-$latest-linux-$arch"
	download "$name.tar.gz"
	tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
	new="$tmp/$name"
	[ "$("$new/sstpconnect" version)" = "$latest" ] || die "the release contains another version, nothing was installed"

	# Copy first, then exchange by renaming, so that there is always a complete program. A connection
	# stays up, the old program keeps running until it ends.
	mkdir -p "$BIN_DIR"
	cp "$new/sstpconnect" "$BIN_DIR/.sstpconnect.new"
	chmod 755 "$BIN_DIR/.sstpconnect.new"
	mv -f "$BIN_DIR/.sstpconnect.new" "$program"

	data=${XDG_DATA_HOME:-$HOME/.local/share}
	mkdir -p "$data/applications" "$data/icons/hicolor/256x256/apps" "$data/sstpconnect"
	sed "s|PROGRAM|$program|" "$new/sstpconnect.desktop" >"$data/applications/sstpconnect.desktop"
	cp "$new/sstpconnect.png" "$data/icons/hicolor/256x256/apps/"
	cp -R "$new/licenses" "$data/sstpconnect/"

	if [ -n "$installed" ]; then
		say "Updated SSTP Connect from $installed to $latest."
	else
		say "Installed SSTP Connect $latest. Open it from the menu, or run: sstpconnect"
	fi
	case ":$PATH:" in
	*":$BIN_DIR:"*) ;;
	*) say "Your terminal does not look in $BIN_DIR yet. Log in again, or add it to PATH." ;;
	esac
	for tool in ip systemctl; do
		command -v "$tool" >/dev/null 2>&1 || say "WARNING: SSTP Connect needs the program $tool, which is not installed."
	done
}

install_mac() {
	[ "$(sw_vers -productVersion | cut -d. -f1)" -ge 13 ] || die "SSTP Connect needs macOS 13 or later"
	[ -d "$APP_DIR" ] || die "$APP_DIR does not exist"
	find_release

	installed=$(plist_version "$APP" || true)
	if [ "$installed" = "$latest" ]; then
		say "SSTP Connect $latest is already installed."
		return
	fi
	# The second name is from before version 0.5.0.
	if pgrep -f '^/Library/PrivilegedHelperTools/local\.sstpconnect\.helper serve' >/dev/null ||
		pgrep -f "$APP/Contents/MacOS/sstpconnect helper" >/dev/null; then
		die "SSTP Connect is connected. Disconnect first."
	fi

	zip="SSTP-Connect-$latest.zip"
	download "$zip"
	/usr/bin/ditto -x -k "$tmp/$zip" "$tmp/new"
	new="$tmp/new/SSTP Connect.app"
	[ "$(plist_version "$new")" = "$latest" ] || die "the release contains another version, nothing was installed"
	/usr/bin/codesign --verify --strict "$new" || die "the app is damaged, nothing was installed"

	sudo=
	if [ ! -w "$APP_DIR" ] || { [ -e "$APP" ] && [ ! -w "$APP" ]; }; then
		say "Changing $APP_DIR needs your password."
		sudo=sudo
	fi
	# Copy first, then exchange by renaming, so that there is always a complete app.
	next="$APP_DIR/.SSTP Connect.new.app"
	old="$APP_DIR/.SSTP Connect.old.app"
	$sudo rm -rf "$next" "$old"
	$sudo /usr/bin/ditto "$new" "$next"
	pkill -f "$APP/Contents/MacOS/SSTP Connect" || true # the old version, it is not connected
	if [ -e "$APP" ]; then $sudo mv "$APP" "$old"; fi
	if ! $sudo mv "$next" "$APP"; then
		if [ -e "$old" ]; then $sudo mv "$old" "$APP"; fi
		die "could not install to $APP_DIR"
	fi
	$sudo rm -rf "$old"

	if [ -n "$installed" ]; then
		say "Updated SSTP Connect from $installed to $latest."
	else
		say "Installed SSTP Connect $latest in $APP_DIR. Open it from there."
	fi
}

main
