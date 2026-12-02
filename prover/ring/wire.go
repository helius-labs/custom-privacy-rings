package ring

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

var errNotCanonical = errors.New("custom-ring: a value is not canonical lowercase 0x hex")

// wireField is a BN254 scalar on the wire, 0x and 64 lowercase hex digits below r.
type wireField struct{ *big.Int }

// wireBytes is a byte string on the wire, 0x and lowercase hex, its length fixed by the circuit array it fills.
type wireBytes []byte

func (f wireField) MarshalJSON() ([]byte, error) {
	if f.Int == nil {
		return nil, errors.New("custom-ring: missing field")
	}
	var b [32]byte
	return json.Marshal(wireBytes(f.FillBytes(b[:])))
}

func (f *wireField) UnmarshalJSON(data []byte) error {
	var b wireBytes
	if err := b.UnmarshalJSON(data); err != nil {
		return err
	}
	value := new(big.Int).SetBytes(b)
	if len(b) != 32 || value.Cmp(fr.Modulus()) >= 0 {
		return errNotCanonical
	}
	f.Int = value
	return nil
}

func (b wireBytes) MarshalJSON() ([]byte, error) {
	return json.Marshal("0x" + hex.EncodeToString(b))
}

func (b *wireBytes) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return errors.New("custom-ring: null value")
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	decoded, err := decodeCanonicalHex(s)
	if err != nil {
		return err
	}
	*b = decoded
	return nil
}

func decodeCanonicalHex(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, "0x") || strings.ToLower(encoded) != encoded {
		return nil, errNotCanonical
	}
	decoded, err := hex.DecodeString(encoded[2:])
	if err != nil {
		return nil, errNotCanonical
	}
	return decoded, nil
}
