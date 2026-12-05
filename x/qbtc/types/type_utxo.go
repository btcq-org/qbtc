package types

import "fmt"

func (m *UTXO) GetKey() string {
	return fmt.Sprintf("%s-%d", m.Txid, m.Vout)
}

// ValidateTxid checks that txid is in canonical form: 64 lowercase hex
// characters, as Bitcoin Core writes it. A UTXO is stored under its txid
// string, and hex ignores case, so a second spelling of one txid would be a
// second, separately claimable UTXO.
func ValidateTxid(txid string) error {
	if len(txid) != MaxTxIDLength {
		return fmt.Errorf("txid must be %d hex characters, got %d", MaxTxIDLength, len(txid))
	}
	for i := 0; i < len(txid); i++ {
		if c := txid[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("txid must be lowercase hex, got %q at position %d", c, i)
		}
	}
	return nil
}
