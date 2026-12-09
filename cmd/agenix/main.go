package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/lucianweber/agenix-portable/internal/app"
)

// version is set by GoReleaser through -ldflags.
var version string

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	return app.Run(ctx, os.Args[1:], buildVersion(), app.DefaultRuntime())
}
