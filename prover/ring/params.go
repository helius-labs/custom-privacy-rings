package ring

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/helius-labs/zolana/prover/server/prover/common"
	proofrequest "github.com/helius-labs/zolana/prover/server/prover/request"
)

// Request fields carry the circuit field names, their tags the wire names.

type RequestHead struct {
	CircuitType     common.CircuitType `json:"circuitType"`
	PublicInputHash wireField          `json:"publicInputHash"`
}

func (h RequestHead) head() RequestHead { return h }

type headed interface {
	head() RequestHead
}

type Opening struct {
	Domain        wireField `json:"domain"`
	TreeID        wireField `json:"treeId"`
	OwnerPkHash   wireField `json:"ownerPkHash"`
	NullifierPk   wireField `json:"nullifierPk"`
	Asset         wireField `json:"asset"`
	Amount        wireField `json:"amount"`
	Blinding      wireField `json:"blinding"`
	DataHash      wireField `json:"dataHash"`
	RingDataHash  wireField `json:"ringDataHash"`
	RingProgramID wireField `json:"ringProgramId"`
}

// AuditParams are the envelope wires of a transfer, the ring id sits beside the policy values.
type AuditParams struct {
	FirstNullifier wireField `json:"firstNullifier"`
	TxViewingSk    wireBytes `json:"txViewingSk"`
	AuditorPk      wireBytes `json:"auditorPk"`
	Salt           wireBytes `json:"salt"`
	Layout         uint8     `json:"layout"`
}

// OutputOpening is one output slot, the preimages its record names and the key it is sealed to.
type OutputOpening struct {
	Output       Opening     `json:"output"`
	OwnerKey     wireBytes   `json:"ownerKey"`
	MintChunks   []wireField `json:"mintChunks"`
	RecipientKey wireBytes   `json:"recipientKey"`
}

// EntryOpening names a default-ring input's preimages, zero off one.
type EntryOpening struct {
	OwnerKey   wireBytes   `json:"ownerKey"`
	MintChunks []wireField `json:"mintChunks"`
}

// TrackingRecordParams is one opened tracking leaf.
type TrackingRecordParams struct {
	Member      wireField `json:"member"`
	Next        wireField `json:"next"`
	NullifierPk wireField `json:"nullifierPk"`
	CtHash      wireField `json:"ctHash"`
	ListTag     wireField `json:"listTag"`
	ViewingHash wireField `json:"viewingHash"`
}

// TrackingParams opens every owner row and live ring output under the frame's tracking root.
type TrackingParams struct {
	TrackingRoot     wireField              `json:"trackingRoot"`
	TrackingRecords  []TrackingRecordParams `json:"trackingRecords"`
	TrackingProof    SharedRegistryProof    `json:"trackingProof"`
	TrackingSubjects []PooledSubject        `json:"trackingSubjects"`
	RowEntries       []uint32               `json:"rowEntries"`
	OutputEntries    []uint32               `json:"outputEntries"`
}

// VoucherParams is the signer of the vouch digest, a throwaway pair off a vouched transfer.
type VoucherParams struct {
	PublicKey wireBytes `json:"publicKey"`
	Signature wireBytes `json:"signature"`
}

type TransferParams struct {
	RequestHead
	AuditParams
	InProof         bool        `json:"inProof"`
	Hidden          bool        `json:"hidden"`
	Delegate        bool        `json:"delegate"`
	HasDelegate     bool        `json:"hasDelegate,omitempty"`
	Sender          wireField   `json:"sender"`
	DelegateAsset   wireField   `json:"delegateAsset"`
	PartyIdentities []wireField `json:"partyIdentities"`
	ApprovalMask    uint8       `json:"approvalMask"`
	// Both absent read zero, a frame that discloses nothing.
	ApprovalTotals  *wireField      `json:"approvalTotals,omitempty"`
	ApprovalBlinder *wireField      `json:"approvalBlinder,omitempty"`
	OutputCount     uint8           `json:"outputCount"`
	Outputs         []OutputOpening `json:"outputs"`
	Voucher         VoucherParams   `json:"voucher"`
	InputCount      uint8           `json:"inputCount"`
	// Inputs hold the spent notes in SPP's note order, then dummies.
	Inputs        []Opening      `json:"inputs"`
	AddressChain  wireField      `json:"addressChain"`
	Entries       []EntryOpening `json:"entries,omitempty"`
	SignerCount   uint8          `json:"signerCount"`
	Signers       []wireField    `json:"signers"`
	Rows          []wireField    `json:"rows"`
	PrivateTxHash wireField      `json:"privateTxHash"`
	TrackingParams
	PolicyParams
}

type Source struct {
	ListID uint8 `json:"listId"`
	// Registry is zero for a list the ring's own registry serves, else the curator registry address.
	Registry wireField `json:"registry"`
}

type PolicyTable struct {
	Sources []Source `json:"sources"`
	// Bit i puts list i+1 at owners' salted keys.
	Salted    uint16      `json:"salted"`
	PolicyLen uint8       `json:"policyLen"`
	Rules     []wireField `json:"rules"`
}

type Withdrawal struct {
	Owner  wireField `json:"owner"`
	Asset  wireField `json:"asset"`
	Amount wireField `json:"amount"`
}

type PolicyInputsParams struct {
	WithdrawalCount uint8        `json:"withdrawalCount"`
	WithdrawalHash  wireField    `json:"withdrawalHash"`
	Withdrawals     []Withdrawal `json:"withdrawals"`
	PolicyHash      wireField    `json:"policyHash"`
	RingProgramID   wireField    `json:"ringId"`
	OwnRoot         wireField    `json:"ownRoot"`
	CuratorRoot     wireField    `json:"curatorRoot"`
	PublicAssets    []wireField  `json:"publicAssets"`
	PublicAmounts   []wireField  `json:"publicAmounts"`
	PublicGross     []wireField  `json:"publicGross"`
	PolicyTable
}

type PooledRecord struct {
	Member              wireField   `json:"member"`
	Next                wireField   `json:"next"`
	Lists               uint64      `json:"lists"`
	MintPolicy          wireField   `json:"mintPolicy"`
	WithdrawalThreshold wireField   `json:"withdrawalThreshold"`
	AssetLimits         []wireField `json:"assetLimits"`
}

type PooledSubject struct {
	Member      wireField `json:"member"`
	RecordIndex uint32    `json:"recordIndex"`
}

type PooledEntry struct {
	Own     uint32   `json:"own"`
	Curator []uint32 `json:"curator"`
}

// PooledOwnerEntry takes a zero salt with no tracking row.
type PooledOwnerEntry struct {
	PooledEntry
	Tracking      uint32    `json:"tracking"`
	ListSalt      wireField `json:"listSalt"`
	OwnSalted     uint32    `json:"ownSalted"`
	CuratorSalted []uint32  `json:"curatorSalted"`
}

type SharedRegistryPath struct {
	Index    uint64        `json:"index"`
	Siblings [][]wireField `json:"siblings"`
}

type SharedRegistryProof struct {
	Canopy []wireField          `json:"canopy"`
	Paths  []SharedRegistryPath `json:"paths"`
}

type PolicyParams struct {
	PolicyInputsParams
	OwnRecords      []PooledRecord      `json:"ownRecords"`
	CuratorRecords  []PooledRecord      `json:"curatorRecords"`
	OwnProof        SharedRegistryProof `json:"ownProof"`
	CuratorProof    SharedRegistryProof `json:"curatorProof"`
	OwnSubjects     []PooledSubject     `json:"ownSubjects"`
	CuratorSubjects []PooledSubject     `json:"curatorSubjects"`
	SenderEntries   []PooledOwnerEntry  `json:"senderEntries"`
	VoucherEntry    PooledOwnerEntry    `json:"voucherEntry"`
	// OwnerEntries[o] and AssetEntries[o] index payment o's owner and asset subjects.
	OwnerEntries       []PooledOwnerEntry `json:"ownerEntries"`
	AssetEntries       []PooledEntry      `json:"assetEntries"`
	PublicAssetEntries []uint32           `json:"publicAssetEntries"`
}

type RecordWrite struct {
	Member              wireField   `json:"member"`
	Mask                uint64      `json:"mask"`
	Value               uint64      `json:"value"`
	MintPolicy          wireField   `json:"mintPolicy"`
	WithdrawalThreshold wireField   `json:"withdrawalThreshold"`
	AssetLimits         []wireField `json:"assetLimits"`
}

type RecordWriteProofInput struct {
	Entry                  RecordWrite `json:"entry"`
	Exists                 bool        `json:"exists"`
	OldNext                wireField   `json:"oldNext"`
	OldLists               uint64      `json:"oldLists"`
	OldMintPolicy          wireField   `json:"oldMintPolicy"`
	OldWithdrawalThreshold wireField   `json:"oldWithdrawalThreshold"`
	OldAssetLimits         []wireField `json:"oldAssetLimits"`
	// Index and Path open the member's leaf or the leaf an insert takes.
	Index                  uint64      `json:"index"`
	Path                   []wireField `json:"path"`
	LowMember              wireField   `json:"lowMember"`
	LowNext                wireField   `json:"lowNext"`
	LowLists               uint64      `json:"lowLists"`
	LowMintPolicy          wireField   `json:"lowMintPolicy"`
	LowWithdrawalThreshold wireField   `json:"lowWithdrawalThreshold"`
	LowAssetLimits         []wireField `json:"lowAssetLimits"`
	// LowIndex and LowPath open the low record.
	LowIndex uint64      `json:"lowIndex"`
	LowPath  []wireField `json:"lowPath"`
}

type ApplyParams[W any] struct {
	RequestHead
	OldRoot      wireField `json:"oldRoot"`
	NewRoot      wireField `json:"newRoot"`
	OldNextIndex uint64    `json:"oldNextIndex"`
	NewNextIndex uint64    `json:"newNextIndex"`
	ChainStart   wireField `json:"chainStart"`
	ChainEnd     wireField `json:"chainEnd"`
	Count        uint8     `json:"count"`
	// A nil write past Count assigns zeros.
	Writes []*W `json:"writes"`
}

type ApplyRecordsParams = ApplyParams[RecordWriteProofInput]

type ApplyEnrollmentsParams = ApplyParams[TrackingWrite]

// TrackingEntry mirrors registry.TrackingEntry field for field.
type TrackingEntry struct {
	Member      wireField `json:"member"`
	NullifierPk wireField `json:"nullifierPk"`
	CtHash      wireField `json:"ctHash"`
	ListTag     wireField `json:"listTag"`
	ViewingHash wireField `json:"viewingHash"`
	// The leaf's viewing hash the owner signed against, zero on a first enrollment.
	PriorViewingHash wireField `json:"priorViewingHash"`
	Proven           bool      `json:"proven"`
}

// TrackingWrite is the witness of one applied entry in write order.
type TrackingWrite struct {
	TrackingEntry
	Present bool `json:"present"`
	// The inserted leaf's index and path, zero on any other write.
	Index uint64      `json:"index"`
	Path  []wireField `json:"path"`
	// The owner's own leaf when Present.
	LowRecord TrackingRecordParams `json:"lowRecord"`
	LowIndex  uint64               `json:"lowIndex"`
	LowPath   []wireField          `json:"lowPath"`
}

// PrivateApplyRecordsParams refuses a public request, every private field is required.
type PrivateApplyRecordsParams struct {
	ApplyRecordsParams
	PrivateWrites uint64    `json:"privateWrites"`
	TrackingRoot  wireField `json:"trackingRoot"`
	// A nil owner outside the bitmap assigns zeros.
	Owners []*PrivateOwnerParams `json:"owners"`
}

type PrivateOwnerParams struct {
	ListSalt wireField            `json:"listSalt"`
	Record   TrackingRecordParams `json:"record"`
	Index    uint64               `json:"index"`
	Path     []wireField          `json:"path"`
}

type RegisterKeyParams struct {
	RequestHead
	RingID          wireField `json:"ringId"`
	Member          wireField `json:"member"`
	NullifierSecret wireBytes `json:"nullifierSecret"`
	ListSalt        wireBytes `json:"listSalt"`
	EphSk           wireBytes `json:"ephSk"`
	AuditorPk       wireBytes `json:"auditorPk"`
}

// TrackingOpening mirrors registry.TrackingOpening field for field.
type TrackingOpening struct {
	Present bool                 `json:"present"`
	Record  TrackingRecordParams `json:"record"`
	Path    SharedRegistryPath   `json:"path"`
}

// MergeParams seals a ring's SPP merge output to its auditor and binds SPP's output ciphertext.
type MergeParams struct {
	RequestHead
	OutputUtxoHash       wireField       `json:"outputUtxoHash"`
	FirstNullifier       wireField       `json:"firstNullifier"`
	RingProgramID        wireField       `json:"ringProgramId"`
	AuditorPk            wireBytes       `json:"auditorPk"`
	Payer                wireField       `json:"payer"`
	TrackingRoot         wireField       `json:"trackingRoot"`
	EphSk                wireBytes       `json:"ephSk"`
	RecipientKey         wireBytes       `json:"recipientKey"`
	OwnerKey             wireBytes       `json:"ownerKey"`
	OwnerPkHash          wireField       `json:"ownerPkHash"`
	MintChunks           []wireField     `json:"mintChunks"`
	Asset                wireField       `json:"asset"`
	Amount               wireField       `json:"amount"`
	NullifierPk          wireField       `json:"nullifierPk"`
	Seed                 wireField       `json:"seed"`
	OutputTreeID         wireField       `json:"outputTreeId"`
	OutputRingDataHash   wireField       `json:"outputRingDataHash"`
	OutputCiphertextSalt wireField       `json:"outputCiphertextSalt"`
	Tracking             TrackingOpening `json:"tracking"`
}

// unmarshal refuses an unknown or repeated key, a missing key without omitempty and trailing data.
func unmarshal(data []byte, v any) error {
	if len(data) > maxBodyBytes {
		return fmt.Errorf("custom-ring: request body exceeds %d bytes", maxBodyBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := strictly(decoder, reflect.TypeOf(v).Elem(), 0); err != nil {
		return fmt.Errorf("custom-ring: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("custom-ring: trailing data after the request")
	}
	return json.Unmarshal(data, v)
}

const (
	maxBodyBytes    = proofrequest.MaxBodyBytes
	maxDepth        = 32
	maxJSONArrayLen = 4096
)

var unmarshaler = reflect.TypeFor[json.Unmarshaler]()

// strictly reads one value of t, refusing a key without an exact field, a repeated key and a null t cannot hold.
func strictly(decoder *json.Decoder, t reflect.Type, depth int) error {
	if depth > maxDepth {
		return errors.New("nested too deeply")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	nullable := t.Kind() == reflect.Pointer
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	custom := reflect.PointerTo(t).Implements(unmarshaler)
	if token == nil {
		if nullable {
			return nil
		}
		return errors.New("null value")
	}
	if !custom {
		switch t.Kind() {
		case reflect.Struct:
			return strictObject(decoder, t, token, depth)
		case reflect.Slice, reflect.Array:
			return strictArray(decoder, t, token, depth)
		}
	}
	if _, composite := token.(json.Delim); composite {
		return errors.New("expected a scalar")
	}
	return nil
}

func strictObject(decoder *json.Decoder, t reflect.Type, token json.Token, depth int) error {
	if token != json.Delim('{') {
		return errors.New("expected an object")
	}
	fields := jsonFields(t, nil)
	byName := make(map[string]jsonField, len(fields))
	for _, field := range fields {
		byName[field.name] = field
	}
	seen := make(map[string]bool, len(fields))
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		name, _ := key.(string)
		field, known := byName[name]
		if !known {
			return fmt.Errorf("unknown field %q", name)
		}
		if seen[name] {
			return fmt.Errorf("repeated field %q", name)
		}
		seen[name] = true
		typ := field.typ
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if err := strictly(decoder, typ, depth+1); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	for _, field := range fields {
		if !field.optional && !seen[field.name] {
			return fmt.Errorf("missing field %q", field.name)
		}
	}
	return nil
}

func strictArray(decoder *json.Decoder, t reflect.Type, token json.Token, depth int) error {
	if token != json.Delim('[') {
		return errors.New("expected an array")
	}
	for i := 0; decoder.More(); i++ {
		if i >= maxJSONArrayLen {
			return fmt.Errorf("array exceeds %d elements", maxJSONArrayLen)
		}
		if err := strictly(decoder, t.Elem(), depth+1); err != nil {
			return fmt.Errorf("[%d]: %w", i, err)
		}
	}
	_, err := decoder.Token()
	return err
}

type jsonField struct {
	name     string
	typ      reflect.Type
	optional bool
}

// jsonFields promotes untagged embedded structs as encoding/json does.
func jsonFields(t reflect.Type, fields []jsonField) []jsonField {
	for i := range t.NumField() {
		field := t.Field(i)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.Anonymous && name == "" && field.Type.Kind() == reflect.Struct {
			fields = jsonFields(field.Type, fields)
			continue
		}
		if name == "-" || !field.IsExported() {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields = append(fields, jsonField{name: name, typ: field.Type, optional: slices.Contains(strings.Split(options, ","), "omitempty")})
	}
	return fields
}
