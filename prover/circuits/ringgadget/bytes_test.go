package ringgadget

import (
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type uintBytesCircuit struct {
	Width int `gnark:"-"`
	Value frontend.Variable
	Bytes []frontend.Variable `gnark:",public"`
}

func (c *uintBytesCircuit) Define(api frontend.API) error {
	got := UintBytesBE(api, c.Value, c.Width)
	for i, b := range got {
		api.AssertIsEqual(b, c.Bytes[i])
	}
	return nil
}

func TestUintBytesBEWidthGuard(t *testing.T) {
	q := ecc.BN254.ScalarField()
	for _, width := range []int{math.MinInt, -1, 0, 32, 64, math.MaxInt} {
		circuit := &uintBytesCircuit{Width: width}
		if width > 0 && width <= 64 {
			circuit.Bytes = make([]frontend.Variable, width)
		}
		var err error
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_, err = frontend.Compile(q, r1cs.NewBuilder, circuit)
		}()
		msg := ""
		if recovered != nil {
			msg = fmt.Sprint(recovered)
		} else if err != nil {
			msg = err.Error()
		}
		if !strings.Contains(msg, "UintBytesBE width") {
			t.Fatalf("width %d got %q, want UintBytesBE width guard", width, msg)
		}
	}

	for _, width := range []int{1, 31} {
		schema := &uintBytesCircuit{Width: width, Bytes: make([]frontend.Variable, width)}
		cs, err := frontend.Compile(q, r1cs.NewBuilder, schema)
		if err != nil {
			t.Fatalf("width %d failed to compile %v", width, err)
		}
		limit := new(big.Int).Lsh(big.NewInt(1), uint(byteBits*width))
		maxVal := new(big.Int).Sub(limit, big.NewInt(1))
		for _, v := range []*big.Int{big.NewInt(0), maxVal} {
			buf := make([]byte, width)
			v.FillBytes(buf)
			assign := &uintBytesCircuit{Width: width, Value: v, Bytes: make([]frontend.Variable, width)}
			for i, b := range buf {
				assign.Bytes[i] = b
			}
			w, err := frontend.NewWitness(assign, q)
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(w); err != nil {
				t.Fatalf("width %d value %s rejected %v", width, v, err)
			}
		}
		overflow := &uintBytesCircuit{Width: width, Value: limit, Bytes: make([]frontend.Variable, width)}
		for i := range overflow.Bytes {
			overflow.Bytes[i] = 0
		}
		w, err := frontend.NewWitness(overflow, q)
		if err != nil {
			t.Fatal(err)
		}
		if cs.IsSolved(w) == nil {
			t.Fatalf("width %d accepted overflow value 2^(8*%d)", width, width)
		}
	}
}
