package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/lucianweber/agenix-go/internal/app"
)

var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	return app.Run(ctx, os.Args[1:], version, app.DefaultRuntime())
}
