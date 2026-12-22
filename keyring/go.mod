module github.com/patrickdk77/kanebitsu/keyring

go 1.27

require (
	github.com/hiddeco/sshsig v0.6.0
	github.com/patrickdk77/kanebitsu/api v0.0.0
	go.dedis.ch/kyber/v4 v4.0.2
	golang.org/x/crypto v0.62.0
)

require (
	go.dedis.ch/fixbuf v1.0.3 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/patrickdk77/kanebitsu/api => ../api
