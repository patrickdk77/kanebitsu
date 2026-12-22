module github.com/patrickdk77/kanebitsu/webhook

go 1.27

require (
	filippo.io/nistec v0.0.4
	github.com/anatol/clevis.go v0.0.0-20260526031059-8cd07c1db068
	github.com/anatol/tang.go v0.0.0-20260314012254-926d9c91008f
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/google/go-tpm v0.9.8
	github.com/google/go-tpm-tools v0.3.13-0.20230620182252-4639ecce2aba
	github.com/patrickdk77/kanebitsu/api v0.0.0
	github.com/patrickdk77/kanebitsu/keyring v0.0.0
	github.com/patrickdk77/kanebitsu/pqtls v0.0.0
	github.com/patrickdk77/kanebitsu/slots/tpm v0.0.0
	go.yaml.in/yaml/v3 v3.0.6
)

require (
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/goccy/go-json v0.10.6 // indirect
	github.com/hiddeco/sshsig v0.6.0 // indirect
	github.com/lestrrat-go/blackmagic v1.0.4 // indirect
	github.com/lestrrat-go/dsig v1.3.0 // indirect
	github.com/lestrrat-go/dsig-secp256k1 v1.0.0 // indirect
	github.com/lestrrat-go/httpcc v1.0.1 // indirect
	github.com/lestrrat-go/httprc/v3 v3.0.5 // indirect
	github.com/lestrrat-go/jwx/v3 v3.1.1 // indirect
	github.com/lestrrat-go/option/v2 v2.0.0 // indirect
	github.com/segmentio/asm v1.2.1 // indirect
	github.com/valyala/fastjson v1.6.10 // indirect
	go.dedis.ch/fixbuf v1.0.3 // indirect
	go.dedis.ch/kyber/v4 v4.0.2 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/patrickdk77/kanebitsu/api => ../api

replace github.com/patrickdk77/kanebitsu/keyring => ../keyring

replace github.com/patrickdk77/kanebitsu/pqtls => ../pqtls

replace github.com/patrickdk77/kanebitsu/slots/tpm => ../slots/tpm
