package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/patrickdk77/kanebitsu/cli/app"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	d := app.DefaultDeps()
	d.Version = version
	code := app.Main(ctx, d, os.Args[1:])
	stop()
	os.Exit(code)
}
