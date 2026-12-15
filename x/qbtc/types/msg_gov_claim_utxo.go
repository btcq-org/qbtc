package types

import (
	"strconv"

	se "github.com/cosmos/cosmos-sdk/types/errors"
)

func (m *MsgGovClaimUTXO) ValidateBasic() error {
	if m.Authority == "" {
		return se.ErrInvalidRequest.Wrap("authority is required")
	}
	if len(m.Utxos) == 0 {
		return se.ErrInvalidRequest.Wrap("must provide at least one UTXO to claim")
	}
	for i, utxo := range m.Utxos {
		if utxo.Txid == "" {
			return se.ErrInvalidRequest.Wrap("txid is required")
		}
		if err := ValidateTxid(utxo.Txid); err != nil {
			return se.ErrInvalidRequest.Wrapf("utxos[%d]: %v", i, err)
		}
	}
	return nil
}

func (m *MsgGovClaimUTXO) GetUtxoString() []string {
	utxoIds := make([]string, len(m.Utxos))
	for i, utxo := range m.Utxos {
		utxoIds[i] = utxo.Txid + ":" + strconv.FormatInt(int64(utxo.Vout), 10)
	}
	return utxoIds
}
