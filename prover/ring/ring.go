// Package ring registers the custom ring circuits with the SPP prover server.
package ring

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"

	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana-custom-rings/prover/circuits"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/policy"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/registry"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/shared"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/transfer"
	"github.com/helius-labs/zolana/prover/server/prover/common"
	"github.com/helius-labs/zolana/prover/server/prover/provingkeys"
)

//go:embed proving-keys.lock
var lockfile []byte

func init() {
	for _, key := range Keys {
		common.RegisterExtension(key.extension())
	}
	provingkeys.Register(lockfile)
}

func (k Key) extension() common.ExtensionCircuit {
	switch k.Family {
	case Transfer:
		return bind(k, transfer.NewTransferCircuit, k.transferShape(), (*TransferParams).checkPools)
	case ApplyRecords:
		if k.Private {
			return bind(k, registry.NewPrivateApplyRecordsCircuit, k.Inputs, (*PrivateApplyRecordsParams).checkSlots)
		}
		return bind(k, registry.NewApplyRecordsCircuit, k.Inputs, (*ApplyRecordsParams).checkWrites)
	case ApplyEnrollments:
		return bind(k, registry.NewApplyEnrollmentsCircuit, k.Inputs, (*ApplyEnrollmentsParams).checkWrites)
	case RegisterKey:
		return bind[RegisterKeyParams](k, unsized[registry.RegisterKeyCircuit], struct{}{}, nil)
	case Merge:
		return bind[MergeParams](k, unsized[circuits.MergeCircuit], struct{}{}, nil)
	}
	panic(fmt.Sprintf("ring: no circuit for ring family %d", k.Family))
}

func bind[P headed, S any, C frontend.Circuit](k Key, constructor func(S) (C, error), shape S, check func(*P, Key) error) common.ExtensionCircuit {
	build := func() (frontend.Circuit, error) { return constructor(shape) }
	return common.ExtensionCircuit{
		Type:    k.Circuit,
		KeyFile: k.KeyFile(),
		Circuit: func() frontend.Circuit {
			circuit, err := build()
			if err != nil {
				// Every catalog shape comes from its constructor's own list.
				panic(err)
			}
			return circuit
		},
		Request: func() common.ExtensionRequest { return &request[P]{key: k, build: build, check: check} },
	}
}

func unsized[C any](struct{}) (*C, error) {
	return new(C), nil
}

// request decodes strictly on the server's encoding/json path.
type request[P headed] struct {
	key    Key
	build  func() (frontend.Circuit, error)
	check  func(*P, Key) error
	params *P
}

func (r *request[P]) UnmarshalJSON(data []byte) error {
	r.params = nil
	var params P
	if err := Unmarshal(data, &params); err != nil {
		return err
	}
	if got := params.head().CircuitType; got != r.key.Circuit {
		return fmt.Errorf("custom-ring: a %s request on the %s key", got, r.key.Circuit)
	}
	if r.check != nil {
		if err := r.check(&params, r.key); err != nil {
			return err
		}
	}
	r.params = &params
	return nil
}

func (p *ApplyParams[W]) checkWrites(key Key) error {
	if err := shared.ValidateLength(string(key.Circuit), "write", len(p.Writes), key.Inputs); err != nil {
		return err
	}
	if p.Count == 0 || int(p.Count) > key.Inputs {
		return fmt.Errorf("write count must be between 1 and %d", key.Inputs)
	}
	for i, write := range p.Writes[:p.Count] {
		if write == nil {
			return fmt.Errorf("missing active write at slot %d", i)
		}
	}
	return nil
}

func (p *PrivateApplyRecordsParams) checkSlots(key Key) error {
	if err := p.checkWrites(key); err != nil {
		return err
	}
	if err := shared.ValidateLength(string(key.Circuit), "private owner", len(p.Owners), key.Inputs); err != nil {
		return err
	}
	if p.PrivateWrites == 0 || p.PrivateWrites>>p.Count != 0 {
		return errors.New("private writes must select active slots")
	}
	for i, owner := range p.Owners {
		if p.PrivateWrites&(1<<i) != 0 && owner == nil {
			return fmt.Errorf("missing private owner at slot %d", i)
		}
	}
	return nil
}

func (params *TransferParams) checkPools(key Key) error {
	pools := key.Pools
	if err := params.PolicyParams.validateIndices(pools.RecordPoolShape, pools.Tracking); err != nil {
		return err
	}
	return params.TrackingParams.validateIndices(pools.Tracking)
}

func (p PolicyParams) validateIndices(pools policy.RecordPoolShape, trackingPool int) error {
	if err := validatePoolIndices(p.OwnSubjects, p.OwnProof, pools.Own); err != nil {
		return err
	}
	if err := validatePoolIndices(p.CuratorSubjects, p.CuratorProof, pools.Curator); err != nil {
		return err
	}
	for _, entry := range slices.Concat(p.SenderEntries, p.OwnerEntries, []PooledOwnerEntry{p.VoucherEntry}) {
		if err := entry.validateOwnerIndices(pools); err != nil {
			return err
		}
		if err := poolIndex("tracking subject", entry.Tracking, trackingPool); err != nil {
			return err
		}
	}
	for _, entry := range p.AssetEntries {
		if err := entry.validateIndices(pools); err != nil {
			return err
		}
	}
	for _, index := range p.PublicAssetEntries {
		if err := poolIndex("public asset subject", index, pools.OwnSubjects); err != nil {
			return err
		}
	}
	return nil
}

func (t TrackingParams) validateIndices(size int) error {
	for _, subject := range t.TrackingSubjects {
		if err := poolIndex("tracking record", subject.RecordIndex, size); err != nil {
			return err
		}
	}
	for _, path := range t.TrackingProof.Paths {
		if path.Index >= registry.TrackingCapacity {
			return fmt.Errorf("tracking path index is outside the tree")
		}
	}
	for _, entry := range slices.Concat(t.RowEntries, t.OutputEntries) {
		if err := poolIndex("tracking subject", entry, size); err != nil {
			return err
		}
	}
	return nil
}

func validatePoolIndices(subjects []PooledSubject, proof SharedRegistryProof, records int) error {
	for _, subject := range subjects {
		if err := poolIndex("record", subject.RecordIndex, records); err != nil {
			return err
		}
	}
	for _, path := range proof.Paths {
		if path.Index >= registry.Capacity {
			return fmt.Errorf("policy path index is outside the registry")
		}
	}
	return nil
}

func (e PooledEntry) validateIndices(pools policy.RecordPoolShape) error {
	if err := poolIndex("own subject", e.Own, pools.OwnSubjects); err != nil {
		return err
	}
	for _, index := range e.Curator {
		if err := poolIndex("curator subject", index, pools.CuratorSubjects); err != nil {
			return err
		}
	}
	return nil
}

func (e PooledOwnerEntry) validateOwnerIndices(pools policy.RecordPoolShape) error {
	if err := e.PooledEntry.validateIndices(pools); err != nil {
		return err
	}
	if err := poolIndex("own salted subject", e.OwnSalted, pools.OwnSubjects); err != nil {
		return err
	}
	if err := poolIndex("own ring subject", e.OwnRing, pools.OwnSubjects); err != nil {
		return err
	}
	for _, index := range slices.Concat(e.CuratorSalted, e.CuratorRing) {
		if err := poolIndex("curator salted subject", index, pools.CuratorSubjects); err != nil {
			return err
		}
	}
	return nil
}

func poolIndex(name string, index uint32, size int) error {
	if uint64(index) >= uint64(size) {
		return fmt.Errorf("policy %s index is outside the pool", name)
	}
	return nil
}

// Assignment fails for a request that leaves a circuit value unset or sizes a slice off the key's shape.
func (r *request[P]) Assignment() (frontend.Circuit, error) {
	if r.params == nil {
		return nil, errors.New("missing proof request")
	}
	assignment, err := r.build()
	if err != nil {
		return nil, err
	}
	return assignment, assign(assignment, r.params)
}
