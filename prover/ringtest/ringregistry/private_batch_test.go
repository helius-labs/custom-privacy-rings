package ringregistry_test

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"

	"github.com/helius-labs/zolana-custom-rings/prover/circuits/registry"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/shared"
	"github.com/helius-labs/zolana-custom-rings/prover/ringtest"
	"github.com/helius-labs/zolana-custom-rings/prover/ringtest/ringregistry"
	"github.com/helius-labs/zolana/prover/server/prover-test/spp/spptest"
)

func solvePrivate(c *registry.PrivateApplyRecordsCircuit) error {
	return test.IsSolved(c, c, ecc.BN254.ScalarField())
}

func bindPrivateAs(t testing.TB, c *registry.PrivateApplyRecordsCircuit, restrictive int64) {
	t.Helper()
	fields := []frontend.Variable{
		shared.ApplyRecordsDomain, c.OldRoot, c.NewRoot, c.OldNextIndex, c.NewNextIndex, c.ChainStart, c.ChainEnd, c.Count,
		restrictive, c.PrivateWrites, c.TrackingRoot,
	}
	c.PublicInputHash = spptest.MustHashChain4(t, ringtest.ToBigInts(fields))
}

func TestPrivateWriteOpensTheOwnersTrackingRow(t *testing.T) {
	for _, mask := range []int64{ringregistry.PrivateBlockBit, ringregistry.PrivateAllowBit, ringregistry.PrivateFrozenBit} {
		if err := solvePrivate(ringregistry.PrivateBatch(t, 2, mask)); err != nil {
			t.Fatal(err)
		}
	}
	const owner = "registry.PrivateOwner.Assert"
	for _, tc := range []struct {
		name   string
		mutate func(*registry.PrivateApplyRecordsCircuit)
		frame  string
	}{
		{"another tracking root", func(c *registry.PrivateApplyRecordsCircuit) {
			c.TrackingRoot = ringregistry.NewTracking(t).Root()
		}, owner},
		{"another salt", func(c *registry.PrivateApplyRecordsCircuit) { c.Owners[0].ListSalt = 0x1234 }, owner},
		{"another owner's row", func(c *registry.PrivateApplyRecordsCircuit) {
			c.Owners[0].Record.Member = 103
		}, owner},
		{"an owner absent from the root", func(c *registry.PrivateApplyRecordsCircuit) {
			other := ringregistry.SaltedTracking(t, big.NewInt(13))
			other.Apply(t, ringregistry.TrackingEntry{
				Member: big.NewInt(103), NullifierPk: spptest.MustNullifierPk(t, big.NewInt(9)), CtHash: big.NewInt(19),
				ListTag: ringregistry.ListTag(t, big.NewInt(13)),
			})
			opening := other.Opening(big.NewInt(103))
			c.Owners[0].Record, c.Owners[0].Path = opening.Record.Wires(), opening.Path.Wires()
		}, owner},
		{"an unenrolled owner opened as absent", func(c *registry.PrivateApplyRecordsCircuit) {
			tracking := ringregistry.SaltedTracking(t, big.NewInt(13))
			absent := big.NewInt(103)
			opening := tracking.Opening(absent)
			c.Owners[0].Owner = absent
			c.Owners[0].Present = 0
			c.Owners[0].Record, c.Owners[0].Path = opening.Record.Wires(), opening.Path.Wires()
		}, owner},
		{"the sentinel", func(c *registry.PrivateApplyRecordsCircuit) {
			opening := ringregistry.NewTracking(t).Opening(big.NewInt(1))
			c.Owners[0].Record, c.Owners[0].Path = opening.Record.Wires(), opening.Path.Wires()
		}, owner},
		{"a nonzero owner in an unselected slot", func(c *registry.PrivateApplyRecordsCircuit) {
			c.Owners[1].Owner = 1
		}, owner},
		{"a nonzero salt in an unselected slot", func(c *registry.PrivateApplyRecordsCircuit) {
			c.Owners[1].ListSalt = 1
		}, owner},
		{"a bit past count", func(c *registry.PrivateApplyRecordsCircuit) {
			c.PrivateWrites = 3
			c.Owners[1] = c.Owners[0]
		}, "registry.(*PrivateApplyRecordsCircuit).Define"},
		{"an empty bitmap", func(c *registry.PrivateApplyRecordsCircuit) {
			c.PrivateWrites = 0
			c.Owners[0] = ringregistry.ZeroPrivateOwner()
		}, "registry.(*PrivateApplyRecordsCircuit).privateBits"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ringregistry.PrivateBatch(t, 2, ringregistry.PrivateBlockBit)
			tc.mutate(c)
			ringregistry.BindPrivateBatch(t, c)
			ringtest.RequireRefused(t, solvePrivate(c), tc.frame)
		})
	}
}

func TestPrivateKeyRefusesAPublicMask(t *testing.T) {
	ringtest.RequireRefused(t, solvePrivate(ringregistry.PrivateBatch(t, 2, ringregistry.AllowBit)), "registry.(*PrivateApplyRecordsCircuit).Define")
}

func TestPrivateBatchRestrictiveBit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mask        int64
		restrictive int64
	}{
		{"private allow addition is permissive", ringregistry.PrivateAllowBit, 0},
		{"private block addition is restrictive", ringregistry.PrivateBlockBit, 1},
		{"private frozen addition is restrictive", ringregistry.PrivateFrozenBit, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ringregistry.PrivateBatch(t, 2, tc.mask)
			if got := ringregistry.Restrictive(c.Writes, 1); got != tc.restrictive {
				t.Fatalf("restrictive %d, want %d", got, tc.restrictive)
			}
			if err := solvePrivate(c); err != nil {
				t.Fatal(err)
			}
			bindPrivateAs(t, c, 1-tc.restrictive)
			ringtest.RequireRefused(t, solvePrivate(c), "registry.(*PrivateApplyRecordsCircuit).Define")
		})
	}
	t.Run("private allow clear is restrictive", func(t *testing.T) {
		owner := ringregistry.NewOwnerWrite(t, big.NewInt(13))
		members := ringregistry.New(t)
		members.Apply(t, ringregistry.Entry{Member: owner.Key, Mask: big.NewInt(ringregistry.PrivateAllowBit), Value: big.NewInt(ringregistry.PrivateAllowBit)})
		c, err := registry.NewPrivateApplyRecordsCircuit(2)
		if err != nil {
			t.Fatal(err)
		}
		c.OldRoot, c.OldNextIndex, c.ChainStart = members.Root(), members.NextIndex(), 17
		c.Count, c.PrivateWrites, c.TrackingRoot = 1, 1, owner.Tracking.Root()
		clear := ringregistry.Entry{Member: owner.Key, Mask: big.NewInt(ringregistry.PrivateAllowBit), Value: big.NewInt(0)}
		c.Writes[0], c.Owners[0] = members.Apply(t, clear).Wires(), owner.Owner
		c.Writes[1], c.Owners[1] = ringregistry.ZeroWrite().Wires(), ringregistry.ZeroPrivateOwner()
		c.NewRoot, c.NewNextIndex = members.Root(), members.NextIndex()
		c.ChainEnd = ringtest.MustPoseidonHash(t, ringtest.AsBigInt(c.ChainStart), clear.Hash(t))
		ringregistry.BindPrivateBatch(t, c)
		if got := ringregistry.Restrictive(c.Writes, 1); got != 1 {
			t.Fatalf("restrictive %d, want 1", got)
		}
		if err := solvePrivate(c); err != nil {
			t.Fatal(err)
		}
		bindPrivateAs(t, c, 0)
		ringtest.RequireRefused(t, solvePrivate(c), "registry.(*PrivateApplyRecordsCircuit).Define")
	})
}
