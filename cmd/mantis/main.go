package main

import (
	"context"
	"os"

	"github.com/GAURAVVV30/Mantis/internal/app"
	"github.com/GAURAVVV30/Mantis/internal/cli"
)

var (
	version = "0.1.0-dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	build := app.DefaultBuildInfo(version, commit, date)
	code := cli.Execute(context.Background(), os.Args[1:], os.Stdout, os.Stderr, os.Getenv, build)
	os.Exit(code)
}
