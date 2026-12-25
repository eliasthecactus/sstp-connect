VERSION := 0.3.0
# The GitHub repository that the app asks for updates.
REPO    ?= eliasthecactus/sstp-connect
# The private key that signs releases. Keep it out of the repository.
KEY     ?= $(HOME)/.sstp-connect-update-key.pem
APP     := dist/SSTP Connect.app
ZIP     := dist/SSTP-Connect-$(VERSION).zip
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.repo=$(REPO)
GO      := cd source && go
FUZZTIME := 60s

.PHONY: help app zip sign update-key version notes install test test-slow test-root test-server fuzz clean

help: ## Show this list
	@awk -F ':.*## ' '/^[a-z-]+:.*## /{printf "  make %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

app: ## Build dist/SSTP Connect.app for Apple silicon and Intel
	rm -rf "$(APP)"
	mkdir -p build "$(APP)/Contents/MacOS" "$(APP)/Contents/Resources/licenses"
	for a in arm64 amd64; do \
	  (cd source && CGO_ENABLED=0 GOOS=darwin GOARCH=$$a go build -trimpath -ldflags "$(LDFLAGS)" -o ../build/sstpconnect-$$a .) || exit 1; \
	done
	lipo -create -output "$(APP)/Contents/MacOS/sstpconnect" build/sstpconnect-arm64 build/sstpconnect-amd64
	sed 's/VERSION/$(VERSION)/' packaging/Info.plist > "$(APP)/Contents/Info.plist"
	cp source/vendor/golang.org/x/crypto/LICENSE "$(APP)/Contents/Resources/licenses/golang-x.txt"
	cp source/vendor/software.sslmate.com/src/go-pkcs12/LICENSE "$(APP)/Contents/Resources/licenses/go-pkcs12.txt"
	codesign --force --sign - "$(APP)"
	codesign --verify --strict "$(APP)"
	@echo "Built $(APP) $(VERSION)"

zip: app ## Build the app and pack it as a zip
	ditto -c -k --keepParent "$(APP)" "$(ZIP)"

sign: ## Sign the zip with the update key
	/usr/bin/openssl dgst -sha256 -sign "$(KEY)" -out "$(ZIP).sig" "$(ZIP)"
	/usr/bin/openssl dgst -sha256 -verify source/update_key.pub -signature "$(ZIP).sig" "$(ZIP)"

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

test: ## Run the automated tests, no administrator rights needed
	$(GO) vet . && go test -race -count=1 -cover .

test-slow: ## Also test the detection of a dead server (2 minutes)
	$(GO) vet . && SSTP_SLOW=1 go test -race -count=1 .

test-root: ## Test the real interface, routes and DNS of this Mac (asks for your password)
	mkdir -p build
	$(GO) test -c -o ../build/mac.test .
	sudo build/mac.test -test.run '^TestMac$$' -test.v

test-server: ## Run a local test server to try the app without a real VPN
	SSTP_SERVE="$(CURDIR)/build/test-server" sh -c 'cd source && go test -run "^TestServe$$" -count=1 -timeout 0 -v .'

fuzz: ## Feed random data to the parsers, FUZZTIME=60s each
	$(GO) test -run xxx -fuzz '^FuzzFrame$$' -fuzztime $(FUZZTIME) .
	$(GO) test -run xxx -fuzz '^FuzzInnerPEAP$$' -fuzztime $(FUZZTIME) .
	$(GO) test -run xxx -fuzz '^FuzzImport$$' -fuzztime $(FUZZTIME) .

clean: ## Remove everything that was built
	rm -rf build dist
