# Third-party code

`go-pkcs12` reads the `.p12` file. This is a snapshot of the upstream development version
(https://github.com/SSLMate/go-pkcs12), newer than the release v0.5.0 but without a version of its
own. It was compared with v0.5.0: the differences are support for newer file formats and stricter
checks. Its `go.mod` was written by hand, because the snapshot came without one.

To switch to an official release, run this in `source/`:

    go mod edit -dropreplace software.sslmate.com/src/go-pkcs12
    go get software.sslmate.com/src/go-pkcs12@v0.8.0
    go mod tidy && go mod vendor && rm -r third_party
