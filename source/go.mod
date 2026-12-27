module sstpconnect

go 1.26.0

require (
	github.com/godbus/dbus/v5 v5.2.4
	github.com/rivo/tview v0.42.0
	golang.org/x/crypto v0.58.0
	golang.org/x/sys v0.51.0
	software.sslmate.com/src/go-pkcs12 v0.5.0
)

require (
	github.com/gdamore/encoding v1.0.1 // indirect
	github.com/gdamore/tcell/v2 v2.8.1 // indirect
	github.com/lucasb-eyer/go-colorful v1.2.0 // indirect
	github.com/mattn/go-runewidth v0.0.16 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	golang.org/x/term v0.47.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)

// Upstream snapshot, newer than v0.5.0. See third_party/README.md.
replace software.sslmate.com/src/go-pkcs12 => ./third_party/go-pkcs12
