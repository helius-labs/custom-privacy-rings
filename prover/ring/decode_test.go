package ring

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana-custom-rings/prover/circuits/policy"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/registry"
	"github.com/helius-labs/zolana-custom-rings/prover/circuits/transfer"
	"github.com/helius-labs/zolana-custom-rings/prover/ringtest"
	"github.com/helius-labs/zolana-custom-rings/prover/ringtest/ringregistry"
	"github.com/helius-labs/zolana/prover/server/prover/common"
)

// A request names every value its circuit reads, an omitted one is never assigned zero.
func TestDecodeNamesEveryMissingValue(t *testing.T) {
	for _, key := range Keys {
		_, err := decode(key.Circuit, []byte(`{"circuitType":"`+string(key.Circuit)+`"}`))
		if err == nil || !strings.Contains(err.Error(), `missing field "publicInputHash"`) {
			t.Errorf("%s: an empty request decoded: %v", key.Circuit, err)
		}
	}
}

// Each case changes one value of an honest request.
func TestDecodeRejectsMalformedRequests(t *testing.T) {
	requests := map[common.CircuitType]any{transferKey: hostRequest(t, keyOf(t, transferKey)), batchKey: hostRequest(t, keyOf(t, batchKey))}
	output := func(m map[string]any) map[string]any { return m["outputs"].([]any)[0].(map[string]any) }
	write := func(m map[string]any) map[string]any { return m["writes"].([]any)[0].(map[string]any) }
	modulus := "0x" + ecc.BN254.ScalarField().Text(16)
	canonical := "not canonical lowercase 0x hex"
	for _, tc := range []struct {
		name    string
		circuit common.CircuitType
		tamper  func(map[string]any)
		want    string
	}{
		{"unknown field", transferKey, func(m map[string]any) { m["externalDataHash"] = m["firstNullifier"] }, `unknown field "externalDataHash"`},
		{"settled away field", transferKey, func(m map[string]any) { m["seedOut"] = m["firstNullifier"] }, `unknown field "seedOut"`},
		{"unknown nested field", transferKey, func(m map[string]any) { output(m)["owner"] = m["firstNullifier"] }, `unknown field "owner"`},
		{"field name in another case", transferKey, func(m map[string]any) { m["FirstNullifier"] = m["firstNullifier"]; delete(m, "firstNullifier") }, `unknown field "FirstNullifier"`},
		{"null layout", transferKey, func(m map[string]any) { m["layout"] = nil }, "layout: null value"},
		{"missing field", transferKey, func(m map[string]any) { delete(m, "firstNullifier") }, `missing field "firstNullifier"`},
		{"missing layout", transferKey, func(m map[string]any) { delete(m, "layout") }, `missing field "layout"`},
		{"missing flag", batchKey, func(m map[string]any) { delete(write(m), "exists") }, `writes: [0]: missing field "exists"`},
		{"explicit null approval", transferKey, func(m map[string]any) { m["approvalBlinder"] = nil }, "approvalBlinder: null value"},
		{"null active write", batchKey, func(m map[string]any) { m["writes"].([]any)[0] = nil }, "missing active write"},
		{"null field", transferKey, func(m map[string]any) { m["firstNullifier"] = nil }, "firstNullifier: null value"},
		{"null bytes", transferKey, func(m map[string]any) { m["auditorPk"] = nil }, "auditorPk: null value"},
		{"field at the modulus", transferKey, func(m map[string]any) { m["firstNullifier"] = modulus }, canonical},
		{"uppercase hex", transferKey, func(m map[string]any) { m["auditorPk"] = strings.ToUpper(m["auditorPk"].(string)) }, canonical},
		{"short field", transferKey, func(m map[string]any) { m["firstNullifier"] = "0x01" }, canonical},
		{"long salt", transferKey, func(m map[string]any) { m["salt"] = m["salt"].(string) + "00" }, "Salt: expected 16 values"},
		{"layout as a string", transferKey, func(m map[string]any) { m["layout"] = "2" }, "layout of type uint8"},
		{"layout above a byte", transferKey, func(m map[string]any) { m["layout"] = 256 }, "number 256"},
		{"an output past the capacity", transferKey, func(m map[string]any) { m["outputs"] = append(m["outputs"].([]any), output(m)) }, "Outputs: expected 2 values"},
		{"an owner key one byte short", transferKey, func(m map[string]any) { output(m)["ownerKey"] = output(m)["ownerKey"].(string)[:64] }, "OwnerKey: expected 32 values"},
		{"another key's request", transferKey, func(m map[string]any) { m["circuitType"] = "custom-ring-transfer-4-in24-w4-s4" }, "custom-ring-transfer-4-in24-w4-s4 request on the custom-ring-transfer-2-in24-w4-s4 key"},
		{"a write past the capacity", batchKey, func(m map[string]any) { m["writes"] = append(m["writes"].([]any), write(m)) }, "write count 17, want 16"},
		{"a path one sibling short", batchKey, func(m map[string]any) { write(m)["path"] = write(m)["path"].([]any)[1:] }, "Writes[0].Slot.Siblings[12]: expected 3 values"},
		{"a path one sibling long", batchKey, func(m map[string]any) { write(m)["lowPath"] = append(write(m)["lowPath"].([]any), m["oldRoot"]) }, "Writes[0].LowSlot.Siblings: expected 13 values"},
		{"lists as a string", batchKey, func(m map[string]any) { write(m)["oldLists"] = "1" }, "oldLists of type uint64"},
		{"exists as a number", batchKey, func(m map[string]any) { write(m)["exists"] = 1 }, "exists of type bool"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw map[string]any
			if err := json.Unmarshal(mustMarshal(t, requests[tc.circuit]), &raw); err != nil {
				t.Fatal(err)
			}
			tc.tamper(raw)
			if _, err := decode(tc.circuit, mustMarshal(t, raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	honest := mustMarshal(t, requests[transferKey])
	if _, err := decode(transferKey, append(honest, []byte("{}")...)); err == nil {
		t.Fatal("trailing data decoded")
	}
	repeated := append([]byte(`{"firstNullifier":"0x`+strings.Repeat("00", 32)+`",`), honest[1:]...)
	if _, err := decode(transferKey, repeated); err == nil || !strings.Contains(err.Error(), `repeated field "firstNullifier"`) {
		t.Fatalf("a repeated field decoded: %v", err)
	}
	if _, err := decode("custom-ring-transfer-4-in24-w4-s4", honest); err == nil {
		t.Fatal("a request for the 2-output key decoded on the 4-output key")
	}
	oversized := append(append([]byte(nil), honest...), make([]byte, maxBodyBytes)...)
	for i := len(honest); i < len(oversized); i++ {
		oversized[i] = ' '
	}
	if err := unmarshal(oversized, new(TransferParams)); err == nil || !strings.Contains(err.Error(), "request body exceeds") {
		t.Fatalf("an oversized body decoded: %v", err)
	}
	padded := append([]byte(`{"firstNullifier":"`+strings.Repeat("0", maxBodyBytes)+`"}`), []byte{}...)
	if _, err := decode(transferKey, padded); err == nil || !strings.Contains(err.Error(), "request body exceeds") {
		t.Fatalf("an oversized json request decoded: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(honest, &raw); err != nil {
		t.Fatal(err)
	}
	zero := "0x" + strings.Repeat("00", 32)
	huge := make([]any, maxJSONArrayLen+1)
	for i := range huge {
		huge[i] = zero
	}
	raw["signers"] = huge
	if _, err := decode(transferKey, mustMarshal(t, raw)); err == nil || !strings.Contains(err.Error(), "array exceeds") {
		t.Fatalf("an oversized array decoded: %v", err)
	}
}

// The Rust encoder's table for a PrivateFrozen source, spliced into a host transfer request, reaches the circuit wires.
func TestRustPolicyTableReachesTheAssignment(t *testing.T) {
	var request, table map[string]any
	if err := json.Unmarshal(mustMarshal(t, hostRequest(t, keyOf(t, transferKey))), &request); err != nil {
		t.Fatal(err)
	}
	ringtest.ReadVector(t, "proof/ring-request-policy-table.json", &table)
	maps.Copy(request, table)
	assignment, err := decode(transferKey, mustMarshal(t, request))
	if err != nil {
		t.Fatal(err)
	}
	wires := assignment.(*transfer.TransferCircuit).Table
	sent := uint16(table["salted"].(float64))
	if sent&ringregistry.PrivateFrozenBit == 0 || wires.Salted != frontend.Variable(sent) {
		t.Fatalf("salted %v, the Rust table sends %d", wires.Salted, sent)
	}
	if wires.Sources[policy.NSources-1].ListID != frontend.Variable(uint8(policy.NSources)) {
		t.Fatalf("the PrivateFrozen slot reads list %v", wires.Sources[policy.NSources-1].ListID)
	}
}

func assertAllZeroVariables(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	varType := reflect.TypeFor[frontend.Variable]()
	switch {
	case v.Type() == varType:
		if v.IsNil() {
			t.Fatalf("%s is nil", path)
		}
		if v.Interface() != 0 {
			t.Fatalf("%s = %v, want 0", path, v.Interface())
		}
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if f.Tag.Get("gnark") == "-" {
				continue
			}
			assertAllZeroVariables(t, v.Field(i), path+"."+f.Name)
		}
	case v.Kind() == reflect.Array || v.Kind() == reflect.Slice:
		for i := range v.Len() {
			assertAllZeroVariables(t, v.Index(i), path)
		}
	}
}

func TestPrivateWriteRequiresOwner(t *testing.T) {
	const circuit = "custom-ring-apply-records-private-2"
	batch := ringregistry.PrivateBatch(t, 2, ringregistry.PrivateBlockBit)
	for _, test := range []struct {
		name   string
		change func(*PrivateApplyRecordsParams)
	}{
		{"missing active owner", func(p *PrivateApplyRecordsParams) { p.Owners[0] = nil }},
		{"short owners", func(p *PrivateApplyRecordsParams) { p.Owners = p.Owners[:0] }},
		{"extra owner", func(p *PrivateApplyRecordsParams) { p.Owners = append(p.Owners, nil) }},
		{"empty bitmap", func(p *PrivateApplyRecordsParams) { p.PrivateWrites = 0 }},
		{"bit on padding", func(p *PrivateApplyRecordsParams) { p.PrivateWrites = 2 }},
		{"bit past key width", func(p *PrivateApplyRecordsParams) { p.PrivateWrites = 1 << 63 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := requestOf[PrivateApplyRecordsParams](t, circuit, batch)
			test.change(p)
			req := extensionOf(t, circuit).Request()
			if err := json.Unmarshal(mustMarshal(t, p), req); err == nil {
				t.Fatal("decoded an invalid private batch")
			}
			if _, err := req.Assignment(); err == nil {
				t.Fatal("assigned a rejected private batch")
			}
		})
	}
}

func TestApplyRequestRequiresActiveWrites(t *testing.T) {
	for _, circuit := range []common.CircuitType{applyKey, privateKey, enrollKey} {
		t.Run(string(circuit), func(t *testing.T) {
			var request map[string]any
			body := mustMarshal(t, hostRequest(t, keyOf(t, circuit)))
			if err := json.Unmarshal(body, &request); err != nil {
				t.Fatal(err)
			}
			writes := request["writes"].([]any)
			for _, test := range []struct {
				name   string
				count  int
				writes []any
			}{
				{"empty batch", 0, writes},
				{"count past key width", len(writes) + 1, writes},
				{"extra write slot", 1, append(writes, nil)},
				{"missing write slot", 1, writes[:0]},
				{"null active write", 1, make([]any, len(writes))},
			} {
				t.Run(test.name, func(t *testing.T) {
					request["count"], request["writes"] = test.count, test.writes
					if err := json.Unmarshal(mustMarshal(t, request), extensionOf(t, circuit).Request()); err == nil {
						t.Fatal("decoded an invalid write batch")
					}
				})
			}
		})
	}
}

func TestAssignNilSlotsRoundTrip(t *testing.T) {
	records := applyRequest(t, "custom-ring-apply-records-2", 2)
	records.Count = 1
	records.Writes[1] = nil
	assigned, err := decode("custom-ring-apply-records-2", mustMarshal(t, records))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := frontend.NewWitness(assigned, ecc.BN254.ScalarField()); err != nil {
		t.Fatal(err)
	}
	assertAllZeroVariables(t, reflect.ValueOf(assigned.(*registry.ApplyRecordsCircuit).Writes[1]), "Writes[1]")

	batch := ringregistry.PrivateBatch(t, 2, ringregistry.PrivateBlockBit)
	private := requestOf[PrivateApplyRecordsParams](t, "custom-ring-apply-records-private-2", batch)
	private.Writes[1] = nil
	private.Owners[1] = nil
	assigned, err = decode("custom-ring-apply-records-private-2", mustMarshal(t, private))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := frontend.NewWitness(assigned, ecc.BN254.ScalarField()); err != nil {
		t.Fatal(err)
	}
	pc := assigned.(*registry.PrivateApplyRecordsCircuit)
	assertAllZeroVariables(t, reflect.ValueOf(pc.Writes[1]), "Private.Writes[1]")
	assertAllZeroVariables(t, reflect.ValueOf(pc.Owners[1]), "Private.Owners[1]")
	if pc.Owners[0].Present != frontend.Variable(1) || fmt.Sprint(pc.Owners[0].Owner) != "101" {
		t.Fatalf("unexpected enrolled owner assignment: %+v", pc.Owners[0])
	}
}

func TestUnmarshalRejectsInvalidShapeBeforeAssignment(t *testing.T) {
	cloneMap := func(t *testing.T, v any) map[string]any {
		t.Helper()
		var raw map[string]any
		if err := json.Unmarshal(mustMarshal(t, v), &raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	assertRejected := func(t *testing.T, circuit common.CircuitType, payload []byte, want string) {
		t.Helper()
		req := extensionOf(t, circuit).Request()
		err := json.Unmarshal(payload, req)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("UnmarshalJSON got %v, want substring %q", err, want)
		}
		if _, err := req.Assignment(); err == nil {
			t.Fatal("Assignment succeeded after UnmarshalJSON failed")
		}
	}

	transferReq := hostRequest(t, keyOf(t, transferKey))
	entryReq := hostRequest(t, keyOf(t, entryKey))
	applyReq := hostRequest(t, keyOf(t, applyKey))
	privateReq := hostRequest(t, keyOf(t, privateKey))
	enrollReq := hostRequest(t, keyOf(t, enrollKey))
	registerReq := hostRequest(t, keyOf(t, registerKey))
	mergeReq := hostRequest(t, keyOf(t, mergeKey))

	t.Run("minimal malformed payloads across every family", func(t *testing.T) {
		zeroField := "0x" + strings.Repeat("00", 32)
		for _, tc := range []struct {
			name    string
			circuit common.CircuitType
			base    any
			shrink  func(map[string]any)
			want    string
		}{
			{
				name: "transfer", circuit: transferKey, base: transferReq,
				shrink: func(m map[string]any) {
					m["outputs"] = []any{}
					m["inputs"] = []any{}
					m["signers"] = []any{}
					m["rows"] = []any{}
					m["partyIdentities"] = []any{}
					m["withdrawals"] = []any{}
					m["publicAssets"] = []any{}
					m["publicAmounts"] = []any{}
					m["publicGross"] = []any{}
					m["ownRecords"] = []any{}
					m["curatorRecords"] = []any{}
					m["ownSubjects"] = []any{}
					m["curatorSubjects"] = []any{}
					m["senderEntries"] = []any{}
					m["ownerEntries"] = []any{}
					m["assetEntries"] = []any{}
					m["publicAssetEntries"] = []any{}
					m["trackingRecords"] = []any{}
					m["trackingSubjects"] = []any{}
					m["rowEntries"] = []any{}
					m["outputEntries"] = []any{}
					m["ownProof"] = map[string]any{"canopy": []any{}, "paths": []any{}}
					m["curatorProof"] = map[string]any{"canopy": []any{}, "paths": []any{}}
					m["trackingProof"] = map[string]any{"canopy": []any{}, "paths": []any{}}
					m["voucher"] = map[string]any{"publicKey": "0x00", "signature": "0x00"}
					m["sources"] = []any{}
					m["rules"] = []any{}
					m["txViewingSk"] = "0x00"
					m["auditorPk"] = "0x00"
					m["salt"] = "0x00"
				},
				want: "expected",
			},
			{
				name: "apply records", circuit: applyKey, base: applyReq,
				shrink: func(m map[string]any) {
					w := m["writes"].([]any)[0].(map[string]any)
					w["path"] = []any{}
					w["lowPath"] = []any{}
					w["oldAssetLimits"] = []any{}
					w["lowAssetLimits"] = []any{}
					w["entry"].(map[string]any)["assetLimits"] = []any{}
				},
				want: "expected",
			},
			{
				name: "private apply records", circuit: privateKey, base: privateReq,
				shrink: func(m map[string]any) {
					w := m["writes"].([]any)[0].(map[string]any)
					w["path"] = []any{}
					w["lowPath"] = []any{}
					w["oldAssetLimits"] = []any{}
					w["lowAssetLimits"] = []any{}
					w["entry"].(map[string]any)["assetLimits"] = []any{}
					o := m["owners"].([]any)[0].(map[string]any)
					o["path"] = []any{}
				},
				want: "expected",
			},
			{
				name: "apply enrollments", circuit: enrollKey, base: enrollReq,
				shrink: func(m map[string]any) {
					m["count"] = 1
					writes := m["writes"].([]any)
					w := writes[0].(map[string]any)
					w["path"] = []any{}
					w["lowPath"] = []any{}
					writes[1] = nil
				},
				want: "expected",
			},
			{
				name: "register key", circuit: registerKey, base: registerReq,
				shrink: func(m map[string]any) {
					m["nullifierSecret"] = "0x00"
					m["listSalt"] = "0x00"
					m["ephSk"] = "0x00"
					m["auditorPk"] = "0x00"
				},
				want: "NullifierSecret: expected 32 values",
			},
			{
				name: "merge", circuit: mergeKey, base: mergeReq,
				shrink: func(m map[string]any) {
					m["auditorPk"] = "0x00"
					m["ephSk"] = "0x00"
					m["recipientKey"] = "0x00"
					m["ownerKey"] = "0x00"
					m["mintChunks"] = []any{zeroField}
					m["tracking"].(map[string]any)["path"].(map[string]any)["siblings"] = []any{}
				},
				want: "expected",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := cloneMap(t, tc.base)
				tc.shrink(raw)
				payload := mustMarshal(t, raw)
				if len(payload) > 2500 {
					t.Fatalf("shrunk payload is %d bytes, want at most 2500", len(payload))
				}
				assertRejected(t, tc.circuit, payload, tc.want)
			})
		}
	})

	for _, tc := range []struct {
		name    string
		circuit common.CircuitType
		base    any
		tamper  func(map[string]any)
		want    string
	}{
		{
			"transfer truncated txViewingSk", transferKey, transferReq,
			func(m map[string]any) { m["txViewingSk"] = m["txViewingSk"].(string)[:64] },
			"TxViewingSk: expected 32 values",
		},
		{
			"transfer oversized auditorPk", transferKey, transferReq,
			func(m map[string]any) { m["auditorPk"] = m["auditorPk"].(string) + "00" },
			"AuditorPk: expected 32 values",
		},
		{
			"transfer truncated salt", transferKey, transferReq,
			func(m map[string]any) { m["salt"] = m["salt"].(string)[:32] },
			"Salt: expected 16 values",
		},
		{
			"transfer truncated voucher signature", transferKey, transferReq,
			func(m map[string]any) {
				v := m["voucher"].(map[string]any)
				v["signature"] = v["signature"].(string)[:128]
			},
			"Voucher.Signature: expected 64 values",
		},
		{
			"transfer oversized outputs", transferKey, transferReq,
			func(m map[string]any) { m["outputs"] = append(m["outputs"].([]any), m["outputs"].([]any)[0]) },
			"Outputs: expected 2 values",
		},
		{
			"transfer empty ownRecords", transferKey, transferReq,
			func(m map[string]any) { m["ownRecords"] = []any{} },
			"OwnRecords: expected",
		},
		{
			"transfer unexpected entries on non-entry key", transferKey, transferReq,
			func(m map[string]any) {
				m["entries"] = []any{map[string]any{
					"ownerKey":   "0x" + strings.Repeat("00", 32),
					"mintChunks": []any{"0x" + strings.Repeat("00", 32), "0x" + strings.Repeat("00", 32)},
				}}
			},
			"Entries: expected 0 values",
		},
		{
			"entry transfer missing entries", entryKey, entryReq,
			func(m map[string]any) { delete(m, "entries") },
			"Entries: expected 8 values",
		},
		{
			"entry transfer short entries", entryKey, entryReq,
			func(m map[string]any) { m["entries"] = m["entries"].([]any)[1:] },
			"Entries: expected 8 values",
		},
		{
			"apply records short asset limits", applyKey, applyReq,
			func(m map[string]any) {
				e := m["writes"].([]any)[0].(map[string]any)["entry"].(map[string]any)
				e["assetLimits"] = e["assetLimits"].([]any)[1:]
			},
			"Writes[0].Entry.AssetLimits: expected 3 values",
		},
		{
			"apply records truncated path", applyKey, applyReq,
			func(m map[string]any) {
				w := m["writes"].([]any)[0].(map[string]any)
				w["path"] = w["path"].([]any)[1:]
			},
			"Writes[0].Slot.Siblings[12]: expected 3 values",
		},
		{
			"private apply short owner path", privateKey, privateReq,
			func(m map[string]any) {
				o := m["owners"].([]any)[0].(map[string]any)
				o["path"] = o["path"].([]any)[1:]
			},
			"Owners[0].Path.Siblings[15]: expected 3 values",
		},
		{
			"apply enrollments oversized lowPath", enrollKey, enrollReq,
			func(m map[string]any) {
				w := m["writes"].([]any)[0].(map[string]any)
				w["lowPath"] = append(w["lowPath"].([]any), m["oldRoot"])
			},
			"Writes[0].LowSlot.Siblings: expected 16 values",
		},
		{
			"register key oversized auditorPk", registerKey, registerReq,
			func(m map[string]any) { m["auditorPk"] = m["auditorPk"].(string) + "00" },
			"AuditorPk: expected 32 values",
		},
		{
			"register key missing field", registerKey, registerReq,
			func(m map[string]any) { delete(m, "ringId") },
			`missing field "ringId"`,
		},
		{
			"merge truncated ownerKey", mergeKey, mergeReq,
			func(m map[string]any) { m["ownerKey"] = m["ownerKey"].(string)[:64] },
			"OwnerKey: expected 32 values",
		},
		{
			"merge wrong mintChunks length", mergeKey, mergeReq,
			func(m map[string]any) { m["mintChunks"] = m["mintChunks"].([]any)[:1] },
			"MintChunks: expected 2 values",
		},
		{
			"merge truncated tracking siblings", mergeKey, mergeReq,
			func(m map[string]any) {
				p := m["tracking"].(map[string]any)["path"].(map[string]any)
				p["siblings"] = p["siblings"].([]any)[1:]
			},
			"Tracking.Path.Siblings: expected 16 values",
		},
		{
			"merge missing field", mergeKey, mergeReq,
			func(m map[string]any) { delete(m, "trackingRoot") },
			`missing field "trackingRoot"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := cloneMap(t, tc.base)
			tc.tamper(raw)
			assertRejected(t, tc.circuit, mustMarshal(t, raw), tc.want)
		})
	}

	t.Run("failed reuse clears prior assignment", func(t *testing.T) {
		req := extensionOf(t, registerKey).Request()
		if err := json.Unmarshal(mustMarshal(t, registerReq), req); err != nil {
			t.Fatal(err)
		}
		if _, err := req.Assignment(); err != nil {
			t.Fatal(err)
		}
		raw := cloneMap(t, registerReq)
		raw["ephSk"] = "0x00"
		if err := json.Unmarshal(mustMarshal(t, raw), req); err == nil {
			t.Fatal("accepted truncated ephSk on reused request")
		}
		if _, err := req.Assignment(); err == nil {
			t.Fatal("reused request kept stale assignment after UnmarshalJSON failed")
		}
	})
}
