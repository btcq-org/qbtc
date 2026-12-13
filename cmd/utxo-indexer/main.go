package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/btcq-org/qbtc/bitcoin"
)

var (
	exportUTXO     = flag.Bool("export-utxo", false, "export utxo from db and exit")
	exportUTXOFile = flag.String("export-utxo-file", "", "path to write exported utxos")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() (err error) {
	cfg, err := bitcoin.GetConfig()
	if err != nil {
		return err
	}
	indexer, err := bitcoin.NewIndexer(*cfg)
	if err != nil {
		return err
	}
	// Stop waits for the indexing to end. An error it ended with is returned
	// also when a signal arrived at the same moment.
	defer func() {
		indexer.Stop()
		if err == nil {
			err = indexer.Err()
		}
	}()

	if *exportUTXO {
		summary, err := indexer.ExportUTXO(*exportUTXOFile)
		if err != nil {
			return err
		}
		fmt.Printf("exported %d utxos, %d satoshis in total (%d without the outputs Bitcoin Core leaves out of its UTXO set), as of block %d %s\n",
			summary.Utxos, summary.TotalAmount, summary.SpendableAmount, summary.Height, summary.Hash)
		return nil
	}

	if err := indexer.Start(); err != nil {
		return err
	}
	// wait for the stop height, an error, or a termination signal (Ctrl+C / SIGINT or SIGTERM)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		fmt.Printf("received signal %v, shutting down\n", s)
		return nil
	case <-indexer.Done():
		return indexer.Err()
	}
}
