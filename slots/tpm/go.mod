module github.com/patrickdk77/kanebitsu/slots/tpm

go 1.27

require (
	github.com/google/go-tpm v0.9.8
	github.com/google/go-tpm-tools v0.4.11
	github.com/patrickdk77/kanebitsu/api v0.0.0
	golang.org/x/sys v0.51.0
)

require golang.org/x/crypto v0.62.0 // indirect

replace github.com/patrickdk77/kanebitsu/api => ../../api
