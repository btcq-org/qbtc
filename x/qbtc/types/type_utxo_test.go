package types

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateTxid(t *testing.T) {
	const txid = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
	require.NoError(t, ValidateTxid(txid))
	for name, bad := range map[string]string{
		"empty":            "",
		"short":            txid[:62],
		"long":             txid + "00",
		"uppercase":        strings.ToUpper(txid),
		"one letter upper": txid[:5] + "C" + txid[6:],
		"not hex":          txid[:63] + "g",
		"0x prefix":        "0x" + txid[2:],
	} {
		require.Error(t, ValidateTxid(bad), name)
	}
}
