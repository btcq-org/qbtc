package bitcoin

import (
	"fmt"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/spf13/viper"
)

// DefaultConfirmationDepth is the number of confirmations, the block itself
// included, a block needs before the utxo indexer indexes it.
const DefaultConfirmationDepth = 6

func GetConfig() (*Config, error) {
	viper.SetConfigName("config")
	viper.AddConfigPath(".")
	viper.SetConfigType("json")
	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("error reading config file: %w", err)
	}

	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unable to decode into struct: %w", err)
	}

	return &cfg, nil
}

type Config struct {
	Host        string `mapstructure:"host" json:"host"`
	Port        int64  `mapstructure:"port" json:"port"`
	RPCUser     string `mapstructure:"rpc_user" json:"rpc_user"`
	Password    string `mapstructure:"password" json:"password"`
	LocalDBPath string `mapstructure:"local_db_path" json:"local_db_path"`
	// Timeout bounds each RPC request; zero means no timeout.
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`

	// The fields below are read by the utxo indexer only.

	// Network is the Bitcoin network of the node: mainnet (the default),
	// testnet3, signet or regtest. It decides how addresses are written and
	// which block the chain starts from.
	Network string `mapstructure:"network" json:"network"`
	// ConfirmationDepth is the number of confirmations, the block itself
	// included, a block needs before it is indexed. Zero means
	// DefaultConfirmationDepth.
	ConfirmationDepth int64 `mapstructure:"confirmation_depth" json:"confirmation_depth"`
	// StopHeight is the last height the indexer indexes, the height of the
	// snapshot. Zero means it follows the chain until it is stopped.
	StopHeight int64 `mapstructure:"stop_height" json:"stop_height"`
	// StopHash is the hash the block at StopHeight must have. Every indexed
	// block links to the one before it, so this one hash, taken from a source
	// other than the node, fixes the whole indexed chain.
	StopHash string `mapstructure:"stop_hash" json:"stop_hash"`
}

// chainParams returns the parameters of the configured Bitcoin network.
func (c Config) chainParams() (*chaincfg.Params, error) {
	switch c.Network {
	case "", "mainnet":
		return &chaincfg.MainNetParams, nil
	case "testnet3":
		return &chaincfg.TestNet3Params, nil
	case "signet":
		return &chaincfg.SigNetParams, nil
	case "regtest":
		return &chaincfg.RegressionNetParams, nil
	default:
		return nil, fmt.Errorf("unknown network %q: use mainnet, testnet3, signet or regtest", c.Network)
	}
}

// confirmationDepth returns ConfirmationDepth, or the default when it is unset.
func (c Config) confirmationDepth() int64 {
	if c.ConfirmationDepth == 0 {
		return DefaultConfirmationDepth
	}
	return c.ConfirmationDepth
}

// validateIndexer checks the fields the utxo indexer reads.
func (c Config) validateIndexer() error {
	if _, err := c.chainParams(); err != nil {
		return err
	}
	if c.ConfirmationDepth < 0 {
		return fmt.Errorf("confirmation_depth must not be negative, got %d", c.ConfirmationDepth)
	}
	if c.StopHeight < 0 {
		return fmt.Errorf("stop_height must not be negative, got %d", c.StopHeight)
	}
	if c.StopHash != "" {
		if c.StopHeight == 0 {
			return fmt.Errorf("stop_hash needs a stop_height")
		}
		hash, err := chainhash.NewHashFromStr(c.StopHash)
		if err != nil || hash.String() != c.StopHash {
			return fmt.Errorf("stop_hash must be a block hash of 64 lowercase hex characters, got %q", c.StopHash)
		}
	}
	return nil
}
