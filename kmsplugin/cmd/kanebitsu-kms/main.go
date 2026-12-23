package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/patrickdk77/kanebitsu/kmsplugin"
	"github.com/patrickdk77/kanebitsu/kmsplugin/wire"
)

var version = "dev"

func main() {
	configPath := flag.String("config", kmsplugin.DefaultConfigPath, "config file")
	logLevel := flag.String("log-level", "info", "debug, info, warn or error")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintln(os.Stderr, "kanebitsu-kms: -log-level:", err)
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	kmsplugin.Harden(log)

	if err := run(*configPath, log); err != nil {
		log.Error("kanebitsu-kms stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath string, log *slog.Logger) (err error) {
	cfg, err := kmsplugin.LoadConfig(configPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	deps, err := wire.Build(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, deps.Close())
	}()

	p, err := kmsplugin.New(kmsplugin.Options{
		Config:      cfg,
		Keyring:     deps.Keyring,
		Node:        deps.Node,
		Generations: deps.Generations,
		Logger:      log,
		Relay:       deps.Relay,
	})
	if err != nil {
		return err
	}
	return p.Run(ctx)
}
