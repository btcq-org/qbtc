// Command proof-service is an HTTP service that makes claim proofs and submits
// claims to the qbtc chain.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/btcq-org/qbtc/cmd/proof-service/config"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	flag "github.com/spf13/pflag"
)

var (
	version  string
	revision string
)

const serverIdentity = "proof-service"

func printVersion() {
	fmt.Printf("%s v%s, rev %s\n", serverIdentity, version, revision)
}

func main() {
	showVersion := flag.Bool("version", false, "Shows version")
	logLevel := flag.StringP("log-level", "l", "info", "Log Level")
	pretty := flag.BoolP("pretty-log", "p", false, "Enables prettified logging for local debugging")
	configPath := flag.StringP("config", "c", "", "Path to config file or directory containing config.json")
	flag.Parse()

	initLog(*logLevel, *pretty)

	if *showVersion {
		printVersion()
		return
	}

	cfg, err := config.GetConfig(*configPath)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to load config")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	service, err := NewService(*cfg)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to create proof-service")
	}

	if err := service.Run(ctx); err != nil {
		log.Fatal().Err(err).Msg("proof-service failed")
	}
}

func initLog(level string, pretty bool) {
	l, err := zerolog.ParseLevel(level)
	if err != nil {
		log.Warn().Msgf("%s is not a valid log-level, falling back to 'info'", level)
		l = zerolog.InfoLevel
	}
	var out io.Writer = os.Stdout
	if pretty {
		out = zerolog.ConsoleWriter{Out: os.Stdout}
	}
	zerolog.SetGlobalLevel(l)
	log.Logger = log.Output(out).With().Caller().Str("service", serverIdentity).Logger()
}
