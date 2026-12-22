package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/patrickdk77/kanebitsu/cli/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := app.Main(ctx, app.DefaultDeps(), os.Args[1:])
	stop()
	os.Exit(code)
}
