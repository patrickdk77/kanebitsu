package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/keyring"
	"github.com/patrickdk77/kanebitsu/webhook/server"
)

type keyringVerifier struct{}

func (keyringVerifier) VerifyChain(bootstrap api.SignerSet, chain []api.SignedRecord, gen api.GenerationStore) (*api.Record, error) {
	return keyring.VerifyChain(bootstrap, chain, gen)
}

func (keyringVerifier) VerifySignature(key api.SignerKey, namespace string, msg, sig []byte) error {
	return keyring.VerifySignature(key, namespace, msg, sig)
}

var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/kanebitsu/webhook.yaml", "config file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*configPath, log); err != nil {
		log.Error("kanebitsu-webhook", "err", err)
		os.Exit(1)
	}
}

func run(configPath string, log *slog.Logger) error {
	cfg, err := server.LoadConfig(configPath)
	if err != nil {
		return err
	}
	keys, created, err := server.LoadKeyDir(cfg.KeyDir)
	if err != nil {
		return err
	}
	for _, name := range created {
		log.Info("generated key", "dir", cfg.KeyDir, "file", name)
	}
	src, err := cfg.ChainSource()
	if err != nil {
		return err
	}
	srv, err := server.New(server.Options{
		Keys:          keys,
		Chain:         src,
		Cluster:       cfg.Cluster,
		Bootstrap:     cfg.BootstrapSigners,
		Generation:    server.NewGenerationFile(cfg.GenerationFile),
		Records:       keyringVerifier{},
		Attestation:   cfg.AttestationVerifier(),
		AutoApprove:   cfg.Approval == server.ApprovalAuto,
		RequireAttest: cfg.Attest == server.AttestRequired,
		Hold:          cfg.Hold.Duration,
		Notify:        cfg.Notify,
		Logger:        log,
	}.WithClientAuth(cfg))
	if err != nil {
		return err
	}
	tlsCfg, err := cfg.ServerTLS()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if _, err = srv.Refresh(ctx); err != nil {
		log.Warn("no verified record yet; attested requests and approvals get 503 until one verifies", "err", err)
	}

	hs := server.NewHTTPServer(cfg.Listen, srv.Handler(), tlsCfg)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if serr := hs.Shutdown(sctx); serr != nil {
			log.Warn("shutdown", "err", serr)
		}
	}()
	log.Info("listening", "addr", cfg.Listen, "tls", tlsCfg != nil, "clientAuth", cfg.TLS.ClientAuth, "approval", cfg.Approval, "attest", cfg.Attest, "hold", cfg.Hold.Duration, "signingKeys", keys.SigningThumbprints())
	if tlsCfg != nil {
		err = hs.ListenAndServeTLS("", "")
	} else {
		err = hs.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
