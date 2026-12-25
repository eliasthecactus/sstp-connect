module sstpconnect

go 1.26.0

require (
	golang.org/x/crypto v0.58.0
	golang.org/x/sys v0.51.0
	software.sslmate.com/src/go-pkcs12 v0.5.0
)

// Upstream snapshot, newer than v0.5.0. See third_party/README.md.
replace software.sslmate.com/src/go-pkcs12 => ./third_party/go-pkcs12
