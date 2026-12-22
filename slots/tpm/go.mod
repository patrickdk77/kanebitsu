module github.com/patrickdk77/kanebitsu/slots/tpm

go 1.27

require (
	github.com/google/go-tpm v0.9.8
	github.com/google/go-tpm-tools v0.3.13-0.20230620182252-4639ecce2aba
	github.com/patrickdk77/kanebitsu/api v0.0.0
)

require golang.org/x/sys v0.8.0 // indirect

replace github.com/patrickdk77/kanebitsu/api => ../../api
