VERSION := 0.5.1
# The GitHub repository that the app asks for updates.
REPO    ?= eliasthecactus/sstp-connect
# The private key that signs releases. Keep it out of the repository.
KEY     ?= $(HOME)/.sstp-connect-update-key.pem
APP     := dist/SSTP Connect.app
ZIP     := dist/SSTP-Connect-$(VERSION).zip
LINUX   := sstpconnect-$(VERSION)-linux
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.repo=$(REPO)
GO      := cd source && go
SWIFTC  := xcrun swiftc -swift-version 5 -O -suppress-warnings
FUZZTIME := 60s

.PHONY: help app zip linux sign update-key version notes install test test-go test-keychain test-slow test-root test-keyring test-server fuzz clean

help: ## Show this list
	@awk -F ':.*## ' '/^[a-z-]+:.*## /{printf "  make %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build/sstpconnect-%: FORCE
	cd source && CGO_ENABLED=0 GOOS=darwin GOARCH=$* go build -trimpath -ldflags "$(LDFLAGS)" -o ../$@ .

build/window-%: FORCE
	$(SWIFTC) -parse-as-library -target $*-apple-macos13.0 -o $@ app/*.swift

FORCE:

app: ## Build dist/SSTP Connect.app for Apple silicon and Intel
	rm -rf "$(APP)"
	mkdir -p build "$(APP)/Contents/MacOS" "$(APP)/Contents/Resources/licenses"
	$(MAKE) -j4 build/sstpconnect-arm64 build/sstpconnect-amd64 build/window-arm64 build/window-x86_64
	lipo -create -output "$(APP)/Contents/MacOS/sstpconnect" build/sstpconnect-arm64 build/sstpconnect-amd64
	lipo -create -output "$(APP)/Contents/MacOS/SSTP Connect" build/window-arm64 build/window-x86_64
	cp packaging/AppIcon.icns "$(APP)/Contents/Resources/"
	cp LICENSE "$(APP)/Contents/Resources/licenses/sstp-connect.txt"
	sed 's/VERSION/$(VERSION)/' packaging/Info.plist > "$(APP)/Contents/Info.plist"
	cp source/vendor/golang.org/x/crypto/LICENSE "$(APP)/Contents/Resources/licenses/golang-x.txt"
	cp source/vendor/software.sslmate.com/src/go-pkcs12/LICENSE "$(APP)/Contents/Resources/licenses/go-pkcs12.txt"
	codesign --force --sign - "$(APP)/Contents/MacOS/sstpconnect"
	codesign --force --sign - "$(APP)"
	codesign --verify --strict "$(APP)"
	@echo "Built $(APP) $(VERSION)"

zip: app ## Build the app and pack it as a zip
	ditto -c -k --keepParent "$(APP)" "$(ZIP)"

build/linux-%: FORCE
	mkdir -p dist "$@/$(LINUX)-$*/licenses"
	cd source && CGO_ENABLED=0 GOOS=linux GOARCH=$* go build -trimpath -ldflags "$(LDFLAGS)" -o "../$@/$(LINUX)-$*/sstpconnect" .
	cp packaging/sstpconnect.desktop "$@/$(LINUX)-$*/"
	cp docs/icon.png "$@/$(LINUX)-$*/sstpconnect.png"
	cp LICENSE "$@/$(LINUX)-$*/licenses/sstp-connect.txt"
	cp source/vendor/golang.org/x/crypto/LICENSE "$@/$(LINUX)-$*/licenses/golang-x.txt"
	cd source/vendor && for l in $$(find github.com software.sslmate.com -name 'LICENSE*'); do \
		cp "$$l" "../../$@/$(LINUX)-$*/licenses/$$(dirname "$$l" | tr / -).txt" || exit 1; \
	done
	COPYFILE_DISABLE=1 tar --no-xattrs --numeric-owner -czf "dist/$(LINUX)-$*.tar.gz" -C "$@" "$(LINUX)-$*"

linux: build/linux-amd64 build/linux-arm64 ## Build and pack the program for Linux

sign: ## Sign the zip and the files for Linux with the update key
	for f in "$(ZIP)" $(wildcard dist/$(LINUX)-*.tar.gz); do \
		/usr/bin/openssl dgst -sha256 -sign "$(KEY)" -out "$$f.sig" "$$f" && \
		/usr/bin/openssl dgst -sha256 -verify source/update_key.pub -signature "$$f.sig" "$$f" || exit 1; \
	done

update-key: ## Create the key that signs releases (once)
	@test ! -e "$(KEY)" || { echo "$(KEY) exists already. A new key would lock out installed apps."; exit 1; }
	umask 077 && /usr/bin/openssl ecparam -name prime256v1 -genkey -noout -out "$(KEY)"
	/usr/bin/openssl ec -in "$(KEY)" -pubout -out source/update_key.pub
	@echo "Private key: $(KEY) (keep a copy in your password manager)"
	@echo "Public key:  source/update_key.pub (commit it)"

version:
	@echo $(VERSION)

notes: ## Print the changelog of this version
	@awk '/^## /{p=($$2=="$(VERSION)")} p&&!/^## /' CHANGELOG.md

install: app ## Build the app and copy it to /Applications
	rm -rf "/Applications/SSTP Connect.app"
	ditto "$(APP)" "/Applications/SSTP Connect.app"

test: test-go test-keychain ## Run the automated tests, no administrator rights needed

test-keychain: ## Test the use of the Keychain, with a temporary one
	mkdir -p build
	$(SWIFTC) -o build/keychain-test app/Keychain.swift app/tests/main.swift
	build/keychain-test

test-go: ## Test the VPN part, also on Linux
	$(GO) vet . && go test -race -count=1 -cover .

test-slow: ## Also test the detection of a dead server (2 minutes)
	$(GO) vet . && SSTP_SLOW=1 go test -race -count=1 .

test-root: ## Test the real interface, routes and DNS of this computer (asks for your password)
	mkdir -p build
	$(GO) test -c -o ../build/root.test .
	sudo build/root.test -test.run '^Test(Mac|Linux)' -test.v

test-keyring: ## Test the service on Linux with a real keyring (needs dbus and gnome-keyring)
	mkdir -p build
	$(GO) test -c -o ../build/keyring.test .
	HOME=$$(mktemp -d) DISPLAY=:0 SSTP_KEYRING=1 dbus-run-session -- sh -c 'printf secret | gnome-keyring-daemon --unlock --components=secrets >/dev/null && build/keyring.test -test.v -test.run "^Test(Service|Window)"'

test-server: ## Run a local test server to try the app without a real VPN
	SSTP_SERVE="$(CURDIR)/build/test-server" sh -c 'cd source && go test -run "^TestServe$$" -count=1 -timeout 0 -v .'

fuzz: ## Feed random data to the parsers, FUZZTIME=60s each
	$(GO) test -run xxx -fuzz '^FuzzFrame$$' -fuzztime $(FUZZTIME) .
	$(GO) test -run xxx -fuzz '^FuzzInnerPEAP$$' -fuzztime $(FUZZTIME) .
	$(GO) test -run xxx -fuzz '^FuzzImport$$' -fuzztime $(FUZZTIME) .

clean: ## Remove everything that was built
	rm -rf build dist
