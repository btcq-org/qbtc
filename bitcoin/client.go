package bitcoin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcjson"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// ErrUnexpectedBlock is returned when the node answers a request for one block
// with the data of another.
var ErrUnexpectedBlock = errors.New("the bitcoin node returned a different block than requested")

type BtcClient struct {
	cfg    Config
	client *rpc.Client
	logger zerolog.Logger
}

// NewBtcClient connects to a Bitcoin node.
func NewBtcClient(cfg Config) (*BtcClient, error) {
	client, err := newClient(cfg.Host, cfg.Port, cfg.RPCUser, cfg.Password, cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("failed to create rpc client: %w", err)
	}
	return &BtcClient{
		cfg:    cfg,
		client: client,
		logger: log.With().Str("module", "BtcClient").Logger(),
	}, nil
}

// newClient returns a client connection to a UTXO daemon.
// A positive timeout bounds each HTTP request.
func newClient(host string, port int64, user, password string, timeout time.Duration) (*rpc.Client, error) {
	authFn := func(h http.Header) error {
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
		h.Set("Authorization", fmt.Sprintf("Basic %s", auth))
		return nil
	}

	// default to http if no scheme is specified
	if !strings.Contains(host, "://") {
		host = "http://" + host
	}
	if port != 80 && port != 443 {
		host = fmt.Sprintf("%s:%d", host, port)
	}
	opts := []rpc.ClientOption{rpc.WithHTTPAuth(authFn)}
	if timeout > 0 {
		opts = append(opts, rpc.WithHTTPClient(&http.Client{Timeout: timeout}))
	}
	c, err := rpc.DialOptions(context.Background(), host, opts...)
	if err != nil {
		return nil, err
	}

	return c, nil
}

// GetBlockHeaderAt returns the header of the best-chain block at height.
func (c *BtcClient) GetBlockHeaderAt(height int64) (*wire.BlockHeader, error) {
	hash, err := c.GetBlockHash(height)
	if err != nil {
		return nil, err
	}
	var headerHex string
	if err := c.client.Call(&headerHex, "getblockheader", hash, false); err != nil {
		return nil, extractBTCError(err)
	}
	raw, err := hex.DecodeString(headerHex)
	if err != nil {
		return nil, fmt.Errorf("decode header %s hex: %w", hash, err)
	}
	var header wire.BlockHeader
	if err := header.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("decode header %s: %w", hash, err)
	}
	if got := header.BlockHash().String(); got != hash {
		return nil, fmt.Errorf("%w: header %s for %s", ErrUnexpectedBlock, got, hash)
	}
	return &header, nil
}

// GetBlock returns the raw block with the given hash (getblock verbosity 0).
func (c *BtcClient) GetBlock(hash string) (*wire.MsgBlock, error) {
	var blockHex string
	if err := c.client.Call(&blockHex, "getblock", hash, 0); err != nil {
		return nil, extractBTCError(err)
	}
	raw, err := hex.DecodeString(blockHex)
	if err != nil {
		return nil, fmt.Errorf("decode block %s hex: %w", hash, err)
	}
	var block wire.MsgBlock
	if err := block.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("decode block %s: %w", hash, err)
	}
	if got := block.BlockHash().String(); got != hash {
		return nil, fmt.Errorf("%w: block %s for %s", ErrUnexpectedBlock, got, hash)
	}
	return &block, nil
}

// GetBlockConfirmations returns the number of confirmations the node counts
// for the block with the given hash, the block itself included. It is -1 when
// the block is not on the node's best chain.
func (c *BtcClient) GetBlockConfirmations(hash string) (int64, error) {
	var header struct {
		Hash          string `json:"hash"`
		Confirmations int64  `json:"confirmations"`
	}
	if err := c.client.Call(&header, "getblockheader", hash, true); err != nil {
		return 0, extractBTCError(err)
	}
	if header.Hash != hash {
		return 0, fmt.Errorf("%w: header %s for %s", ErrUnexpectedBlock, header.Hash, hash)
	}
	return header.Confirmations, nil
}

// GetBlockCount returns the height of the node's best chain tip.
func (c *BtcClient) GetBlockCount() (int64, error) {
	var count int64
	err := c.client.Call(&count, "getblockcount")
	return count, extractBTCError(err)
}

func (c *BtcClient) GetBlockHash(height int64) (string, error) {
	var hash string
	err := c.client.Call(&hash, "getblockhash", height)
	return hash, extractBTCError(err)
}

func (c *BtcClient) Close() error {
	if c.client != nil {
		c.client.Close()
		c.logger.Info().Msg("rpc client closed")
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////////////
// Helpers
////////////////////////////////////////////////////////////////////////////////////////

// Ethereum RPC returns an error with the response appended to the HTTP status like:
// 404 Not Found: {"error":{"code":-32601,"message":"Method not found"},"id":1}
//
// This makes best effort to extract and return the error as a btcjson.RPCError.
func extractBTCError(err error) error {
	if err == nil {
		return nil
	}

	// split the error into the HTTP status and the JSON response
	parts := strings.SplitN(err.Error(), ": ", 2)
	if len(parts) != 2 {
		return err
	}

	// parse the JSON response
	var response struct {
		Error struct {
			Code    btcjson.RPCErrorCode `json:"code"`
			Message string               `json:"message"`
		} `json:"error"`
	}
	if jsonErr := json.Unmarshal([]byte(parts[1]), &response); jsonErr != nil {
		return err
	}

	// return the error message
	return btcjson.NewRPCError(response.Error.Code, response.Error.Message)
}
