module github.com/patrickdk77/kanebitsu/e2e

go 1.27.0

require (
	filippo.io/age v1.4.0
	github.com/container-storage-interface/spec v1.14.0
	github.com/google/go-tpm-tools v0.3.13-0.20230620182252-4639ecce2aba
	github.com/patrickdk77/kanebitsu/api v0.0.0
	github.com/patrickdk77/kanebitsu/pqtls v0.0.0
	golang.org/x/crypto v0.62.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/google/go-tpm v0.3.4-0.20230613064043-511507721cb1 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
)

replace (
	github.com/patrickdk77/kanebitsu/api => ../api
	github.com/patrickdk77/kanebitsu/pqtls => ../pqtls
)
