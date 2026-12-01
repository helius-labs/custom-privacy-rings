use bytemuck::Zeroable;
use custom_ring_interface::{
    enrollment_intent::EnrollmentIntent,
    key_catalog::{ApplyMode, RingCircuit},
    mint_policy_write,
    owner_grant::OwnerGrant,
    storage::{RegistryId, Revision, RootUpdate, StorageError, StorageRegistry},
    storage_instruction::{
        tag, ApplyEnrollmentsIxData, ApplyEnrollmentsRequest, EnrollIxData, InitializeIxData,
        InitializeTrackingIxData, OwnerGrantIxData, StorageUpdateIxData,
        SubmitEnrollmentIntentRequest, ENROLLMENT_BATCH,
    },
    tagged_x25519,
    tracking::{
        TrackingRegistry, TRACKING_CAPACITY, TRACKING_EMPTY_ROOT, TRACKING_ROOT_HISTORY,
        ZERO_NULLIFIER_PUBKEY,
    },
    verifying_key, ApplyRecordsIxData, CustomRingProof, PlainGroth16Proof, RecordWrite,
    RecordWriteData, WriteRecordsIxData, READER_KEY_ED25519, ROOT_HISTORY, TAGGED_X25519_KEY_LEN,
    VIEWING_PUBKEY_TAG,
};
use litesvm::LiteSVM;
use serde_json::Value;
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::{Keypair, Signer};
use solana_transaction_error::TransactionError;
use spr_client::{
    compile_message,
    prover::{Proof, ProofCompressed},
    sign_transaction, ComputeBudgetConfig,
};
use zolana_ring_client::{
    EnrollmentIntentHost, OwnerGrantHost, StorageRegistryAddress, StorageUpdateCodec,
    TrackingRegistryHost,
};
use zolana_ring_member_registry::{MemberRecord, QuadPath, RecordWriteProofInput};
use zolana_ring_policy::{ListId, ListSet, MintPolicy};

const PROGRAM: Address = custom_ring_interface::STORAGE_PROGRAM_ID;
const GRACE: u64 = 10;
const REGISTRY_ID: RegistryId = RegistryId([1; 32]);
const CURATOR_ID: RegistryId = RegistryId([2; 32]);
const PRIVATE_ID: RegistryId = RegistryId([3; 32]);
const RING_ID: [u8; 32] = [7; 32];
const SYSTEM: Address = Address::new_from_array([0; 32]);
/// Any address serves the CPI owner.
const CPI_OWNER_PROGRAM: Address = Address::new_from_array([0x63; 32]);

fn auditor() -> [u8; TAGGED_X25519_KEY_LEN] {
    let mut key = [9; TAGGED_X25519_KEY_LEN];
    key[0] = VIEWING_PUBKEY_TAG;
    key
}

fn enroll_ix(viewing_u: [u8; 32]) -> EnrollIxData {
    EnrollIxData {
        nullifier_pk: [3; 32],
        list_tag: [4; 32],
        viewing_u,
        eph_u: [5; 32],
        ciphertext: [6; 64],
    }
}

struct Store {
    svm: LiteSVM,
    authority: Keypair,
    payer: Keypair,
    registry: Address,
    tracking: Address,
    proofs: Value,
}

impl Store {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        svm.warp_to_slot(0);
        svm.add_program(
            PROGRAM,
            &std::fs::read(deploy_dir().join("storage_program.so")).unwrap(),
        )
        .unwrap();
        let authority = Keypair::new_from_array([9; 32]);
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        let registry = StorageRegistry::find_address(&authority.pubkey(), &REGISTRY_ID).0;
        let tracking = TrackingRegistry::find_address(&authority.pubkey(), &RING_ID).0;
        let proofs: Value =
            serde_json::from_str(include_str!("../../../programs/storage/tests/proofs.json"))
                .unwrap();
        // The apply proofs bind the registry address.
        assert_eq!(hex::encode(registry), proofs["registry"].as_str().unwrap());
        Self {
            svm,
            authority,
            payer,
            registry,
            tracking,
            proofs,
        }
    }

    fn initialize(&mut self, grace_slots: u64) {
        let (registry, data) = (
            self.registry,
            InitializeIxData {
                registry_id: REGISTRY_ID,
                grace_slots: grace_slots.to_le_bytes(),
                ring_id: RING_ID,
                tracking_registry: Address::default(),
            },
        );
        self.send_as_authority(self.initialize_instruction(registry, &data))
            .unwrap();
    }

    /// A source a salted list may read, `ring_id` zero makes it a curator's.
    fn initialize_pinned(&mut self, registry_id: RegistryId, ring_id: [u8; 32]) -> Address {
        let source = StorageRegistry::find_address(&self.authority.pubkey(), &registry_id).0;
        let data = InitializeIxData {
            registry_id,
            grace_slots: GRACE.to_le_bytes(),
            ring_id,
            tracking_registry: self.tracking,
        };
        self.send_as_authority(self.initialize_instruction(source, &data))
            .unwrap();
        source
    }

    fn initialize_instruction(&self, registry: Address, data: &InitializeIxData) -> Instruction {
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new_readonly(self.authority.pubkey(), true),
                AccountMeta::new(registry, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
            data: [&[tag::INITIALIZE], bytemuck::bytes_of(data)].concat(),
        }
    }

    fn initialize_tracking_instruction(&self, data: &InitializeTrackingIxData) -> Instruction {
        let registry = TrackingRegistry::find_address(&self.authority.pubkey(), &data.ring_id).0;
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new_readonly(self.authority.pubkey(), true),
                AccountMeta::new(registry, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
            data: [&[tag::INITIALIZE_TRACKING], bytemuck::bytes_of(data)].concat(),
        }
    }

    fn initialize_tracking(&mut self) {
        let data = InitializeTrackingIxData {
            ring_id: RING_ID,
            auditor_pubkey: auditor(),
        };
        self.send_as_authority(self.initialize_tracking_instruction(&data))
            .unwrap();
    }

    /// A second ring's registry, created beside the store's own.
    fn initialize_other_tracking(&mut self) -> Address {
        let data = InitializeTrackingIxData {
            ring_id: [8; 32],
            auditor_pubkey: auditor(),
        };
        self.send_as_authority(self.initialize_tracking_instruction(&data))
            .unwrap();
        TrackingRegistry::find_address(&self.authority.pubkey(), &data.ring_id).0
    }

    fn seed(&mut self, address: Address, data: &[u8]) {
        let mut account = self.svm.get_account(&self.payer.pubkey()).unwrap();
        account.lamports = self.svm.minimum_balance_for_rent_exemption(data.len());
        account.data = data.to_vec();
        account.owner = PROGRAM;
        self.svm.set_account(address, account).unwrap();
    }

    fn submit_intent(
        &self,
        owner: &Address,
        request: &SubmitEnrollmentIntentRequest<'_>,
    ) -> Instruction {
        self.submit_intent_for(self.payer.pubkey(), owner, self.tracking, request)
    }

    fn submit_intent_for(
        &self,
        payer: Address,
        owner: &Address,
        registry: Address,
        request: &SubmitEnrollmentIntentRequest<'_>,
    ) -> Instruction {
        let intent = EnrollmentIntent::find_address(&registry, owner).0;
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new(payer, true),
                AccountMeta::new_readonly(*owner, true),
                AccountMeta::new_readonly(registry, false),
                AccountMeta::new(intent, false),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
            data: request.encode_instruction(),
        }
    }

    fn cancel_intent(&self, owner: &Address, payer: Address, registry: Address) -> Instruction {
        let intent = EnrollmentIntent::find_address(&registry, owner).0;
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new_readonly(*owner, true),
                AccountMeta::new(payer, false),
                AccountMeta::new_readonly(registry, false),
                AccountMeta::new(intent, false),
            ],
            data: vec![tag::CANCEL_ENROLLMENT_INTENT],
        }
    }

    fn apply_enrollments(
        &self,
        revision: u64,
        new_next_index: u64,
        intents: &[(Address, Address)],
    ) -> Instruction {
        let header = ApplyEnrollmentsIxData {
            revision: revision.into(),
            proof: CustomRingProof::zeroed(),
            new_root: [8; 32],
            new_next_index: new_next_index.to_le_bytes(),
            count: intents.len() as u8,
        };
        let request = ApplyEnrollmentsRequest { ix: &header };
        let mut accounts = vec![
            AccountMeta::new_readonly(self.authority.pubkey(), true),
            AccountMeta::new(self.tracking, false),
            AccountMeta::new_readonly(PROGRAM, false),
        ];
        for &(intent, payer) in intents {
            accounts.push(AccountMeta::new(intent, false));
            accounts.push(AccountMeta::new(payer, false));
        }
        Instruction {
            program_id: PROGRAM,
            accounts,
            data: [&[tag::APPLY_ENROLLMENTS], request.encode()].concat(),
        }
    }

    fn grant(&self, owner: &Address, reader: [u8; 34], active: u8) -> Instruction {
        let data = OwnerGrantIxData { reader, active };
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new_readonly(*owner, true),
                AccountMeta::new_readonly(self.tracking, false),
                AccountMeta::new(
                    OwnerGrant::find_address(&self.tracking, owner, &reader).0,
                    false,
                ),
                AccountMeta::new_readonly(SYSTEM, false),
            ],
            data: [&[tag::OWNER_GRANT], bytemuck::bytes_of(&data)].concat(),
        }
    }

    /// An update at `revision` past every check ahead of the proof, the zero proof fails there.
    fn zero_proof_update(&self, revision: u64, list: ListId) -> Instruction {
        self.zero_proof_update_of(self.registry, revision, list)
    }

    /// A private list names the tracking revision zero and the pinned registry after the source.
    fn zero_proof_update_of(&self, registry: Address, revision: u64, list: ListId) -> Instruction {
        let apply = ApplyRecordsIxData {
            new_root: [8; 32],
            new_next_index: 2u64.to_le_bytes(),
            ..ApplyRecordsIxData::zeroed()
        };
        let private = ListSet::PRIVATE_LISTS.contains(list);
        let writes = [RecordWriteData {
            member: allow_write().member,
            lists: WriteRecordsIxData {
                mask: list.record_bit().to_le_bytes(),
                value: list.record_bit().to_le_bytes(),
            },
            mint_policy: mint_policy_write(None),
        }];
        let data = StorageUpdateIxData {
            revision: revision.into(),
            writes: &writes,
            asset_writes: &[],
            tracking_revision: private.then(Revision::default),
            apply: &apply,
        };
        let mut accounts = vec![
            AccountMeta::new_readonly(self.authority.pubkey(), true),
            AccountMeta::new(registry, false),
        ];
        if private {
            accounts.push(AccountMeta::new_readonly(self.tracking, false));
        }
        Instruction {
            program_id: PROGRAM,
            accounts,
            data: [vec![tag::UPDATE], data.encode().unwrap()].concat(),
        }
    }

    fn private_update(&self, registry: Address) -> Instruction {
        self.zero_proof_update_of(registry, 0, ListId::PrivateBlock)
    }

    fn update(&self, revision: u64) -> Instruction {
        let vector = &self.proofs[format!("update{revision}")];
        let writes = vector["writes"]
            .as_array()
            .unwrap()
            .iter()
            .map(write)
            .collect::<Vec<_>>();
        let apply = ApplyRecordsIxData {
            proof: proof(vector),
            new_root: field(&vector["root"]),
            new_next_index: vector["nextIndex"].as_u64().unwrap().to_le_bytes(),
            restrictive: u8::from(vector["restrictive"].as_bool().unwrap()),
        };
        let data = StorageUpdateIxData {
            revision: revision.into(),
            writes: &writes,
            asset_writes: &[],
            tracking_revision: None,
            apply: &apply,
        };
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new_readonly(self.authority.pubkey(), true),
                AccountMeta::new(self.registry, false),
            ],
            data: [vec![tag::UPDATE], data.encode().unwrap()].concat(),
        }
    }

    fn update_authority(&self, authority: &Keypair, new_authority: &Keypair) -> Instruction {
        Instruction {
            program_id: PROGRAM,
            accounts: vec![
                AccountMeta::new_readonly(authority.pubkey(), true),
                AccountMeta::new_readonly(new_authority.pubkey(), true),
                AccountMeta::new(self.registry, false),
            ],
            data: vec![tag::UPDATE_AUTHORITY],
        }
    }

    fn registry(&self) -> StorageRegistry {
        *bytemuck::from_bytes(&self.svm.get_account(&self.registry).unwrap().data)
    }

    fn tracking_registry(&self) -> TrackingRegistry {
        *bytemuck::from_bytes(&self.svm.get_account(&self.tracking).unwrap().data)
    }

    fn set_tracking_registry(&mut self, registry: &TrackingRegistry) {
        self.seed(self.tracking, bytemuck::bytes_of(registry));
    }

    fn root(&self, revision: u64) -> Result<[u8; 32], StorageError> {
        self.registry().root(
            Revision::from(revision),
            self.svm.get_sysvar::<solana_clock::Clock>().slot,
        )
    }

    fn send_as_authority(&mut self, instruction: Instruction) -> Result<(), TransactionError> {
        let authority = self.authority.insecure_clone();
        self.send(instruction, &[&authority])
    }

    fn send(
        &mut self,
        instruction: Instruction,
        signers: &[&Keypair],
    ) -> Result<(), TransactionError> {
        self.send_all(&[instruction], signers)
    }

    fn send_all(
        &mut self,
        instructions: &[Instruction],
        signers: &[&Keypair],
    ) -> Result<(), TransactionError> {
        self.svm.expire_blockhash();
        let signers = [&self.payer]
            .into_iter()
            .chain(signers.iter().copied())
            .map(|signer| signer as &dyn Signer)
            .collect::<Vec<_>>();
        let message = compile_message(
            &self.payer.pubkey(),
            instructions,
            self.svm.latest_blockhash(),
            ComputeBudgetConfig::new(1_400_000),
        )
        .unwrap();
        let transaction = sign_transaction(message, &signers).unwrap();
        self.svm
            .send_transaction(transaction)
            .map(|_| ())
            .map_err(|failed| failed.err)
    }

    fn add_cpi_owner(&mut self) -> Address {
        self.svm
            .add_program(
                CPI_OWNER_PROGRAM,
                &std::fs::read(deploy_dir().join("storage_cpi_owner.so")).unwrap(),
            )
            .unwrap();
        cpi_owner()
    }
}

fn deploy_dir() -> std::path::PathBuf {
    std::env::var_os("SBF_OUT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/deploy").into())
}

fn cpi_owner() -> Address {
    Address::find_program_address(&[b"owner"], &CPI_OWNER_PROGRAM).0
}

/// Forwards `instruction` through the CPI owner, the owner signs its PDA.
fn through_cpi_owner(mut instruction: Instruction) -> Instruction {
    let owner = cpi_owner();
    instruction.program_id = CPI_OWNER_PROGRAM;
    instruction
        .accounts
        .iter_mut()
        .filter(|meta| meta.pubkey == owner)
        .for_each(|meta| meta.is_signer = false);
    instruction
        .accounts
        .push(AccountMeta::new_readonly(PROGRAM, false));
    instruction
}

/// A zero proof's refusal, a circuit with no key yet refuses earlier and never passes.
fn key_refusal(circuit: Option<RingCircuit>) -> StorageError {
    match circuit.and_then(verifying_key) {
        Some(_) => StorageError::ProofVerificationFailed,
        None => StorageError::UnsupportedBatch,
    }
}

fn allow_write() -> RecordWriteData {
    RecordWriteData {
        member: [1; 32],
        lists: WriteRecordsIxData {
            mask: 1u64.to_le_bytes(),
            value: 1u64.to_le_bytes(),
        },
        mint_policy: mint_policy_write(None),
    }
}

fn refusal(code: impl Into<pinocchio::error::ProgramError>) -> Result<(), TransactionError> {
    let pinocchio::error::ProgramError::Custom(code) = code.into() else {
        panic!("expected a custom error");
    };
    Err(TransactionError::InstructionError(
        0,
        InstructionError::Custom(code),
    ))
}

fn rotation(viewing_u: &[u8; 32]) -> SubmitEnrollmentIntentRequest<'_> {
    SubmitEnrollmentIntentRequest::Rotate {
        viewing_u,
        prior_viewing_u: &[8; 32],
        prior_seq: &[0; 8],
    }
}

fn write(entry: &Value) -> RecordWriteData {
    RecordWriteData {
        member: field(&entry["member"]),
        lists: WriteRecordsIxData {
            mask: entry["mask"].as_u64().unwrap().to_le_bytes(),
            value: entry["value"].as_u64().unwrap().to_le_bytes(),
        },
        mint_policy: mint_policy_write(None),
    }
}

fn field(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap().strip_prefix("0x").unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn proof(vector: &Value) -> CustomRingProof {
    let compressed =
        ProofCompressed::try_from(Proof::from_gnark_json(&vector["proof"].to_string()).unwrap())
            .unwrap();
    let commitment = compressed.commitment.unwrap();
    CustomRingProof {
        groth16: PlainGroth16Proof {
            proof_a: compressed.a,
            proof_b: compressed.compressed_b().unwrap(),
            proof_c: compressed.c,
        },
        commitment: commitment.commitment,
        commitment_pok: commitment.commitment_pok,
    }
}

#[test]
fn authority_rotates_and_the_old_authority_is_refused() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let old = store.authority.insecure_clone();
    let new = Keypair::new();
    store
        .send(store.update_authority(&old, &new), &[&old, &new])
        .unwrap();
    assert_eq!(
        store.send(store.update_authority(&old, &old), &[&old]),
        refusal(StorageError::Unauthorized)
    );
    assert_eq!(
        store.send_as_authority(store.zero_proof_update(0, ListId::Reader)),
        refusal(StorageError::Unauthorized)
    );
    let mut update = store.zero_proof_update(0, ListId::Reader);
    update.accounts[0].pubkey = new.pubkey();
    assert_eq!(
        store.send(update, &[&new]),
        refusal(StorageError::ProofVerificationFailed)
    );
}

#[test]
fn unknown_tags_are_refused() {
    let mut store = Store::new();
    store.initialize(GRACE);
    for unknown in [2, 3, 5, 6, 13] {
        let mut instruction = store.zero_proof_update(0, ListId::Block);
        instruction.data[0] = unknown;
        assert_eq!(
            store.send_as_authority(instruction),
            refusal(StorageError::InvalidInstructionData)
        );
    }
}

#[test]
fn the_event_tag_accepts_any_bytes_and_writes_nothing() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let registry = store.registry();
    let mut forged = store.zero_proof_update(0, ListId::Block);
    forged.data[0] = tag::EMIT_EVENT;
    assert_eq!(store.send_as_authority(forged), Ok(()));
    assert_eq!(store.registry(), registry);
}

#[test]
fn an_update_reaches_the_proof_past_its_revision_and_authority() {
    let mut store = Store::new();
    store.initialize(GRACE);
    for list in [ListId::Reader, ListId::Block] {
        assert_eq!(
            store.send_as_authority(store.zero_proof_update(0, list)),
            refusal(StorageError::ProofVerificationFailed)
        );
    }
    assert_eq!(
        store.send_as_authority(store.zero_proof_update(1, ListId::Reader)),
        refusal(StorageError::RevisionChanged)
    );
    let mut wrong_authority = store.zero_proof_update(0, ListId::Reader);
    wrong_authority.accounts[0].pubkey = store.payer.pubkey();
    assert_eq!(
        store.send(wrong_authority, &[]),
        refusal(StorageError::Unauthorized)
    );
}

/// A full history lets a graced update reach its proof, a failed proof writes nothing.
#[test]
fn a_failed_proof_leaves_the_full_history_unchanged() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let mut full = store.registry();
    full.roots[ROOT_HISTORY - 1].expires_at = GRACE.to_le_bytes();
    store.seed(store.registry, bytemuck::bytes_of(&full));
    assert_eq!(
        store.send_as_authority(store.zero_proof_update(0, ListId::Reader)),
        refusal(StorageError::ProofVerificationFailed)
    );
    assert_eq!(
        store.send_as_authority(store.zero_proof_update(0, ListId::Block)),
        refusal(StorageError::ProofVerificationFailed)
    );
    store.svm.warp_to_slot(GRACE);
    assert_eq!(
        store.send_as_authority(store.zero_proof_update(0, ListId::Reader)),
        refusal(StorageError::ProofVerificationFailed)
    );
    assert_eq!(store.registry(), full);
}

#[test]
fn a_tracking_registry_pins_ring_and_auditor_at_its_canonical_address() {
    let mut store = Store::new();
    store.initialize_tracking();
    let registry = store.tracking_registry();
    assert_eq!(registry.ring_id, RING_ID);
    assert_eq!(registry.auditor_pubkey, auditor());
    assert_eq!(registry.newest().hash, TRACKING_EMPTY_ROOT);
    assert_eq!(registry.next_index(), 1);
    assert_eq!(registry.authority, store.authority.pubkey());
    let data = InitializeTrackingIxData {
        ring_id: RING_ID,
        auditor_pubkey: auditor(),
    };
    assert_eq!(
        store.send_as_authority(store.initialize_tracking_instruction(&data)),
        refusal(StorageError::AlreadyInitialized)
    );
    let mut unsigned = store.initialize_tracking_instruction(&data);
    unsigned.accounts[1].is_signer = false;
    assert_eq!(
        store.send(unsigned, &[]),
        refusal(StorageError::MissingSignature)
    );
    let other = InitializeTrackingIxData {
        ring_id: [8; 32],
        ..data
    };
    let mut misplaced = store.initialize_tracking_instruction(&other);
    misplaced.accounts[2].pubkey = store.tracking;
    assert_eq!(
        store.send_as_authority(misplaced),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    let untagged = InitializeTrackingIxData {
        ring_id: [8; 32],
        auditor_pubkey: [9; TAGGED_X25519_KEY_LEN],
    };
    assert_eq!(
        store.send_as_authority(store.initialize_tracking_instruction(&untagged)),
        refusal(StorageError::InvalidAuditorKey)
    );
    let mut low_order_u = [0; 32];
    low_order_u[0] = 1;
    let low_order = InitializeTrackingIxData {
        ring_id: [8; 32],
        auditor_pubkey: tagged_x25519(&low_order_u),
    };
    assert_eq!(
        store.send_as_authority(store.initialize_tracking_instruction(&low_order)),
        refusal(StorageError::InvalidAuditorKey)
    );
}

const VIEWING: [u8; 32] = [9; 32];

fn past_every_apply_check(store: &mut Store, instruction: Instruction, count: u64) {
    let expected = key_refusal(RingCircuit::apply_enrollments(count));
    assert_eq!(store.send_as_authority(instruction), refusal(expected));
}

fn submit_rotations(store: &mut Store, count: usize) -> Vec<(Address, Address)> {
    let payer = store.payer.pubkey();
    let request = rotation(&VIEWING);
    (0..count)
        .map(|_| {
            let owner = Keypair::new();
            let ix = store.submit_intent(&owner.pubkey(), &request);
            store.send(ix, &[&owner]).unwrap();
            let intent = EnrollmentIntent::find_address(&store.tracking, &owner.pubkey()).0;
            (intent, payer)
        })
        .collect()
}

#[test]
fn enrollment_intents_open_cancel_and_refund_payer_rent() {
    let mut store = Store::new();
    store.initialize(GRACE);
    store.initialize_tracking();
    let owner = Keypair::new();
    let rent_payer = Keypair::new();
    store.svm.airdrop(&rent_payer.pubkey(), 10_000_000).unwrap();
    let rent = store
        .svm
        .minimum_balance_for_rent_exemption(EnrollmentIntent::SIZE);
    let valid = rotation(&VIEWING);

    let mut unsigned_owner =
        store.submit_intent_for(rent_payer.pubkey(), &owner.pubkey(), store.tracking, &valid);
    unsigned_owner.accounts[1].is_signer = false;
    assert_eq!(
        store.send(unsigned_owner, &[&rent_payer]),
        refusal(StorageError::MissingSignature)
    );
    let mut unsigned_payer =
        store.submit_intent_for(rent_payer.pubkey(), &owner.pubkey(), store.tracking, &valid);
    unsigned_payer.accounts[0].is_signer = false;
    assert_eq!(
        store.send(unsigned_payer, &[&owner]),
        refusal(StorageError::MissingSignature)
    );
    let mut bad_system =
        store.submit_intent_for(rent_payer.pubkey(), &owner.pubkey(), store.tracking, &valid);
    bad_system.accounts[4].pubkey = PROGRAM;
    assert_eq!(
        store.send(bad_system, &[&rent_payer, &owner]),
        refusal(StorageError::InvalidSystemProgram)
    );
    let zero_viewing = rotation(&[0; 32]);
    assert_eq!(
        store.send(
            store.submit_intent(&owner.pubkey(), &zero_viewing),
            &[&owner]
        ),
        refusal(StorageError::NonCanonicalViewingKey)
    );
    let max_seq = u64::MAX.to_le_bytes();
    let overflow = SubmitEnrollmentIntentRequest::Rotate {
        viewing_u: &VIEWING,
        prior_viewing_u: &[8; 32],
        prior_seq: &max_seq,
    };
    assert_eq!(
        store.send(store.submit_intent(&owner.pubkey(), &overflow), &[&owner]),
        refusal(StorageError::InvalidInstructionData)
    );
    let zero_key = EnrollIxData {
        nullifier_pk: ZERO_NULLIFIER_PUBKEY,
        ..enroll_ix(VIEWING)
    };
    let proof = CustomRingProof::zeroed();
    let enroll_zero = SubmitEnrollmentIntentRequest::Enroll {
        ix: &zero_key,
        proof: &proof,
    };
    assert_eq!(
        store.send(
            store.submit_intent(&owner.pubkey(), &enroll_zero),
            &[&owner]
        ),
        refusal(StorageError::ZeroNullifierKey)
    );
    let sealed = enroll_ix(VIEWING);
    let enroll_bad_proof = SubmitEnrollmentIntentRequest::Enroll {
        ix: &sealed,
        proof: &proof,
    };
    assert_eq!(
        store.send(
            store.submit_intent(&owner.pubkey(), &enroll_bad_proof),
            &[&owner]
        ),
        refusal(StorageError::ProofVerificationFailed)
    );
    let mut wrong_pda = store.submit_intent(&owner.pubkey(), &valid);
    wrong_pda.accounts[3].pubkey = Address::new_unique();
    assert_eq!(
        store.send(wrong_pda, &[&owner]),
        refusal(StorageError::InvalidInstructionData)
    );
    let mut wrong_registry = store.submit_intent(&owner.pubkey(), &valid);
    wrong_registry.accounts[2].pubkey = store.registry;
    assert_eq!(
        store.send(wrong_registry, &[&owner]),
        refusal(StorageError::InvalidTrackingRegistry)
    );

    let before_balance = store
        .svm
        .get_account(&rent_payer.pubkey())
        .unwrap()
        .lamports;
    store
        .send(
            store.submit_intent_for(rent_payer.pubkey(), &owner.pubkey(), store.tracking, &valid),
            &[&rent_payer, &owner],
        )
        .unwrap();
    let intent_pda = EnrollmentIntent::find_address(&store.tracking, &owner.pubkey()).0;
    let account = store.svm.get_account(&intent_pda).unwrap();
    assert_eq!(account.lamports, rent);
    assert_eq!(
        store
            .svm
            .get_account(&rent_payer.pubkey())
            .unwrap()
            .lamports,
        before_balance - rent
    );
    let decoded = EnrollmentIntent::decode(&account.owner, &account.data).unwrap();
    assert_eq!(decoded.owner, owner.pubkey());
    assert_eq!(decoded.payer, rent_payer.pubkey());
    assert_eq!(decoded.rotate_data(), Some((&VIEWING, &[8; 32], 0)));

    assert_eq!(
        store.send(
            store.submit_intent_for(rent_payer.pubkey(), &owner.pubkey(), store.tracking, &valid),
            &[&rent_payer, &owner]
        ),
        refusal(StorageError::AlreadyInitialized)
    );

    let mut trailing = store.cancel_intent(&owner.pubkey(), rent_payer.pubkey(), store.tracking);
    trailing.data.push(1);
    assert_eq!(
        store.send(trailing, &[&owner]),
        refusal(StorageError::InvalidInstructionData)
    );
    let mut unsigned_cancel =
        store.cancel_intent(&owner.pubkey(), rent_payer.pubkey(), store.tracking);
    unsigned_cancel.accounts[0].is_signer = false;
    assert_eq!(
        store.send(unsigned_cancel, &[]),
        refusal(StorageError::MissingSignature)
    );
    let mut bad_cancel_registry =
        store.cancel_intent(&owner.pubkey(), rent_payer.pubkey(), store.tracking);
    bad_cancel_registry.accounts[2].pubkey = store.registry;
    assert_eq!(
        store.send(bad_cancel_registry, &[&owner]),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    let stranger = Keypair::new();
    assert_eq!(
        store.send(
            store.cancel_intent(&owner.pubkey(), stranger.pubkey(), store.tracking),
            &[&owner]
        ),
        refusal(StorageError::Unauthorized)
    );

    store
        .send(
            store.cancel_intent(&owner.pubkey(), rent_payer.pubkey(), store.tracking),
            &[&owner],
        )
        .unwrap();
    assert_eq!(
        store
            .svm
            .get_account(&intent_pda)
            .map_or(0, |closed| closed.lamports),
        0
    );
    assert_eq!(
        store
            .svm
            .get_account(&rent_payer.pubkey())
            .unwrap()
            .lamports,
        before_balance
    );

    store
        .send(
            store.submit_intent_for(rent_payer.pubkey(), &owner.pubkey(), store.tracking, &valid),
            &[&rent_payer, &owner],
        )
        .unwrap();
}

#[test]
fn a_program_owner_submits_and_cancels_enrollment_intent_through_cpi() {
    let mut store = Store::new();
    store.initialize_tracking();
    let owner = store.add_cpi_owner();
    let rent_payer = Keypair::new();
    store.svm.airdrop(&rent_payer.pubkey(), 10_000_000).unwrap();
    let before_balance = store
        .svm
        .get_account(&rent_payer.pubkey())
        .unwrap()
        .lamports;
    let rent = store
        .svm
        .minimum_balance_for_rent_exemption(EnrollmentIntent::SIZE);
    let request = rotation(&VIEWING);

    let submit = store.submit_intent_for(rent_payer.pubkey(), &owner, store.tracking, &request);
    store
        .send(through_cpi_owner(submit), &[&rent_payer])
        .unwrap();
    let intent_pda = EnrollmentIntent::find_address(&store.tracking, &owner).0;
    let account = store.svm.get_account(&intent_pda).unwrap();
    let decoded = EnrollmentIntent::decode(&account.owner, &account.data).unwrap();
    assert_eq!(decoded.owner, owner);
    assert_eq!(decoded.payer, rent_payer.pubkey());
    assert_eq!(
        store
            .svm
            .get_account(&rent_payer.pubkey())
            .unwrap()
            .lamports,
        before_balance - rent
    );

    let cancel = store.cancel_intent(&owner, rent_payer.pubkey(), store.tracking);
    store.send(through_cpi_owner(cancel), &[]).unwrap();
    assert_eq!(
        store
            .svm
            .get_account(&intent_pda)
            .map_or(0, |closed| closed.lamports),
        0
    );
    assert_eq!(
        store
            .svm
            .get_account(&rent_payer.pubkey())
            .unwrap()
            .lamports,
        before_balance
    );
}

#[test]
fn submitted_intents_reach_the_apply_proof_under_the_registry_authority() {
    let mut store = Store::new();
    store.initialize_tracking();
    let pair = submit_rotations(&mut store, 2);
    let apply_two = store.apply_enrollments(0, 1, &pair);
    past_every_apply_check(&mut store, apply_two, 2);
    assert_eq!(store.tracking_registry().newest().hash, TRACKING_EMPTY_ROOT);
    assert!(store.svm.get_account(&pair[0].0).is_some());

    let mut full = pair;
    full.extend(submit_rotations(&mut store, ENROLLMENT_BATCH - 2));
    assert_eq!(full.len(), ENROLLMENT_BATCH);
    let apply_full = store.apply_enrollments(0, 1, &full);
    past_every_apply_check(&mut store, apply_full, ENROLLMENT_BATCH as u64);
}

#[test]
fn an_apply_needs_the_registry_authority_and_the_storage_program() {
    let mut store = Store::new();
    store.initialize(GRACE);
    store.initialize_tracking();
    let intents = submit_rotations(&mut store, 2);
    let apply = store.apply_enrollments(0, 1, &intents);
    let edited = |edit: &dyn Fn(&mut Instruction)| {
        let mut instruction = apply.clone();
        edit(&mut instruction);
        instruction
    };
    let unsigned = edited(&|ix| ix.accounts[0].is_signer = false);
    assert_eq!(
        store.send(unsigned, &[]),
        refusal(StorageError::MissingSignature)
    );
    let payer = store.payer.pubkey();
    let wrong_authority = edited(&|ix| ix.accounts[0].pubkey = payer);
    assert_eq!(
        store.send(wrong_authority, &[]),
        refusal(StorageError::Unauthorized)
    );
    let registry = store.registry;
    for (instruction, refused) in [
        (
            edited(&|ix| ix.accounts[2].pubkey = SYSTEM),
            StorageError::InvalidStorageProgram,
        ),
        (
            edited(&|ix| ix.accounts[1].pubkey = registry),
            StorageError::InvalidTrackingRegistry,
        ),
    ] {
        assert_eq!(store.send_as_authority(instruction), refusal(refused));
    }
}

#[test]
fn an_apply_validates_intent_accounts_and_batch_bounds() {
    let mut store = Store::new();
    store.initialize_tracking();
    let other_tracking = store.initialize_other_tracking();
    let intents = submit_rotations(&mut store, 2);
    let base = store.apply_enrollments(0, 1, &intents);

    let mut empty = base.clone();
    empty.data[ApplyEnrollmentsIxData::SIZE] = 0;
    assert_eq!(
        store.send_as_authority(empty),
        refusal(StorageError::NoEnrollmentsNamed)
    );
    let mut wide = base.clone();
    wide.data[ApplyEnrollmentsIxData::SIZE] = ENROLLMENT_BATCH as u8 + 1;
    assert_eq!(
        store.send_as_authority(wide),
        refusal(StorageError::BatchTooLarge)
    );
    let mut short = base.clone();
    short.accounts.pop();
    assert_eq!(
        store.send_as_authority(short),
        refusal(StorageError::MissingAccounts)
    );
    let mut extra = base.clone();
    extra
        .accounts
        .push(AccountMeta::new_readonly(Address::new_unique(), false));
    assert_eq!(
        store.send_as_authority(extra),
        refusal(StorageError::InvalidInstructionData)
    );
    let dup = store.apply_enrollments(0, 1, &[intents[0], intents[0]]);
    assert_eq!(
        store.send_as_authority(dup),
        refusal(StorageError::InvalidInstructionData)
    );
    let wrong_payer = store.apply_enrollments(0, 1, &[(intents[0].0, Address::new_unique())]);
    assert_eq!(
        store.send_as_authority(wrong_payer),
        refusal(StorageError::Unauthorized)
    );
    let mut ro_intent = base.clone();
    ro_intent.accounts[3].is_writable = false;
    assert_eq!(
        store.send_as_authority(ro_intent),
        refusal(StorageError::InvalidInstructionData)
    );
    let rent_payer = Keypair::new();
    store
        .svm
        .airdrop(&rent_payer.pubkey(), 100_000_000)
        .unwrap();
    let ro_owner = Keypair::new();
    let ro_request = rotation(&VIEWING);
    store
        .send(
            store.submit_intent_for(
                rent_payer.pubkey(),
                &ro_owner.pubkey(),
                store.tracking,
                &ro_request,
            ),
            &[&rent_payer, &ro_owner],
        )
        .unwrap();
    let ro_intent_pda = EnrollmentIntent::find_address(&store.tracking, &ro_owner.pubkey()).0;
    let mut ro_payer = store.apply_enrollments(0, 1, &[(ro_intent_pda, rent_payer.pubkey())]);
    ro_payer.accounts[4].is_writable = false;
    assert_eq!(
        store.send_as_authority(ro_payer),
        refusal(StorageError::InvalidInstructionData)
    );

    let foreign_owner = Keypair::new();
    let request = rotation(&VIEWING);
    store
        .send(
            store.submit_intent_for(
                store.payer.pubkey(),
                &foreign_owner.pubkey(),
                other_tracking,
                &request,
            ),
            &[&foreign_owner],
        )
        .unwrap();
    let foreign_pda = EnrollmentIntent::find_address(&other_tracking, &foreign_owner.pubkey()).0;
    let foreign = store.apply_enrollments(0, 1, &[(foreign_pda, store.payer.pubkey())]);
    assert_eq!(
        store.send_as_authority(foreign),
        refusal(StorageError::InvalidInstructionData)
    );

    let stale = store.apply_enrollments(1, 1, &intents[..1]);
    assert_eq!(
        store.send_as_authority(stale),
        refusal(StorageError::RevisionChanged)
    );
}

#[test]
fn an_apply_over_unexpired_roots_waits_until_the_oldest_expires() {
    let mut store = Store::new();
    store.initialize_tracking();
    let intents = submit_rotations(&mut store, 2);
    let expiry = store.svm.get_sysvar::<solana_clock::Clock>().slot + 10;
    let mut registry = store.tracking_registry();
    registry.roots[TRACKING_ROOT_HISTORY - 1].hash = [5; 32];
    registry.roots[TRACKING_ROOT_HISTORY - 1].expires_at = expiry.to_le_bytes();
    store.set_tracking_registry(&registry);
    let apply = store.apply_enrollments(0, 1, &intents);
    assert_eq!(
        store.send_as_authority(apply.clone()),
        refusal(StorageError::RootHistoryRetained)
    );
    assert_eq!(store.tracking_registry(), registry);
    store.svm.warp_to_slot(expiry);
    past_every_apply_check(&mut store, apply, 2);
    assert_eq!(store.tracking_registry(), registry);
}

/// The leaf at index 2^32 - 1 is the last one a path opens, an apply past it names no leaf.
#[test]
fn an_apply_past_two_to_the_thirty_two_leaves_is_refused() {
    let mut store = Store::new();
    store.initialize_tracking();
    let intents = submit_rotations(&mut store, 2);
    let before = store.tracking_registry();
    assert_eq!(
        store.send_as_authority(store.apply_enrollments(0, TRACKING_CAPACITY + 1, &intents)),
        refusal(StorageError::TrackingTreeFull)
    );
    assert_eq!(store.tracking_registry(), before);
    let full = store.apply_enrollments(0, TRACKING_CAPACITY, &intents);
    past_every_apply_check(&mut store, full, 2);
}

fn reader(byte: u8) -> [u8; 34] {
    let mut key = [byte; 34];
    key[0] = READER_KEY_ED25519;
    key[33] = 0;
    key
}

#[test]
fn an_owner_grants_and_revokes_a_reader_alone() {
    let mut store = Store::new();
    store.initialize_tracking();
    let owner = Keypair::new();
    let granted = reader(7);
    store
        .send(store.grant(&owner.pubkey(), granted, 1), &[&owner])
        .unwrap();
    let (address, _) = OwnerGrant::find_address(&store.tracking, &owner.pubkey(), &granted);
    let read = |store: &Store| {
        let account = store.svm.get_account(&address).unwrap();
        OwnerGrant::decode(&account.owner, &account.data).unwrap()
    };
    assert!(read(&store).is_active());
    store
        .send(store.grant(&owner.pubkey(), granted, 0), &[&owner])
        .unwrap();
    assert!(!read(&store).is_active());
    store
        .send(store.grant(&owner.pubkey(), granted, 1), &[&owner])
        .unwrap();
    assert!(read(&store).is_active());
}

#[test]
fn a_grant_refuses_a_stranger_and_a_malformed_reader() {
    let mut store = Store::new();
    store.initialize_tracking();
    store.initialize(GRACE);
    let owner = Keypair::new();
    let mut unsigned = store.grant(&owner.pubkey(), reader(7), 1);
    unsigned.accounts[1].is_signer = false;
    assert_eq!(
        store.send(unsigned, &[]),
        refusal(StorageError::MissingSignature)
    );
    let stranger = Keypair::new();
    let mut foreign = store.grant(&stranger.pubkey(), reader(7), 1);
    foreign.accounts[3].pubkey =
        OwnerGrant::find_address(&store.tracking, &owner.pubkey(), &reader(7)).0;
    assert_eq!(
        store.send(foreign, &[&stranger]),
        refusal(StorageError::InvalidOwnerGrant)
    );
    let mut unknown_scheme = reader(7);
    unknown_scheme[0] = 9;
    assert_eq!(
        store.send(store.grant(&owner.pubkey(), unknown_scheme, 1), &[&owner]),
        refusal(StorageError::InvalidReaderKey)
    );
    assert_eq!(
        store.send(store.grant(&owner.pubkey(), reader(7), 2), &[&owner]),
        refusal(StorageError::InvalidInstructionData)
    );
    let mut policy = store.grant(&owner.pubkey(), reader(7), 1);
    policy.accounts[2].pubkey = store.registry;
    assert_eq!(
        store.send(policy, &[&owner]),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    let mut grant_at_registry = store.grant(&owner.pubkey(), reader(7), 1);
    grant_at_registry.accounts[3].pubkey = store.registry;
    assert_eq!(
        store.send(grant_at_registry, &[&owner]),
        refusal(StorageError::InvalidOwnerGrant)
    );
}

/// A grant address names one tracking registry, another registry's grant is a separate account.
#[test]
fn owner_grants_are_bound_to_their_tracking_registry() {
    let mut store = Store::new();
    store.initialize_tracking();
    let other = InitializeTrackingIxData {
        ring_id: [8; 32],
        auditor_pubkey: auditor(),
    };
    store
        .send_as_authority(store.initialize_tracking_instruction(&other))
        .unwrap();
    let other_registry = TrackingRegistry::find_address(&store.authority.pubkey(), &[8; 32]).0;
    let owner = Keypair::new();
    let mut crossed = store.grant(&owner.pubkey(), reader(7), 1);
    crossed.accounts[2].pubkey = other_registry;
    assert_eq!(
        store.send(crossed, &[&owner]),
        refusal(StorageError::InvalidOwnerGrant)
    );
    store
        .send(store.grant(&owner.pubkey(), reader(7), 1), &[&owner])
        .unwrap();
    let other_grant = OwnerGrant::find_address(&other_registry, &owner.pubkey(), &reader(7)).0;
    assert!(store.svm.get_account(&other_grant).is_none());
}

#[test]
fn a_program_owner_writes_its_grant_through_cpi() {
    let mut store = Store::new();
    store.initialize_tracking();
    let owner = store.add_cpi_owner();
    let instruction = store.grant(&owner, reader(7), 1);
    store.send(through_cpi_owner(instruction), &[]).unwrap();
    let address = OwnerGrant::find_address(&store.tracking, &owner, &reader(7)).0;
    let account = store.svm.get_account(&address).unwrap();
    assert!(OwnerGrant::decode(&account.owner, &account.data)
        .unwrap()
        .is_active());
}

#[test]
fn a_curator_initializes_without_a_ring() {
    let mut store = Store::new();
    let curator = StorageRegistry::find_address(&store.authority.pubkey(), &CURATOR_ID).0;
    let data = InitializeIxData {
        registry_id: CURATOR_ID,
        grace_slots: GRACE.to_le_bytes(),
        ring_id: [0; 32],
        tracking_registry: Address::default(),
    };
    store
        .send_as_authority(store.initialize_instruction(curator, &data))
        .unwrap();
    assert_eq!(
        store.send_as_authority(store.initialize_instruction(curator, &data)),
        refusal(StorageError::AlreadyInitialized)
    );
}

#[test]
fn a_registry_takes_its_canonical_address_and_loads_owned_writable_and_initialized() {
    let mut store = Store::new();
    let data = InitializeIxData {
        registry_id: REGISTRY_ID,
        grace_slots: GRACE.to_le_bytes(),
        ring_id: RING_ID,
        tracking_registry: Address::default(),
    };
    let misplaced = InitializeIxData {
        registry_id: CURATOR_ID,
        ..data
    };
    assert_eq!(
        store.send_as_authority(store.initialize_instruction(store.registry, &misplaced)),
        refusal(StorageError::InvalidRegistry)
    );
    let mut read_only = store.initialize_instruction(store.registry, &data);
    read_only.accounts[2].is_writable = false;
    assert_eq!(
        store.send_as_authority(read_only),
        refusal(StorageError::InvalidRegistry)
    );
    store.initialize(GRACE);
    assert_eq!(
        store.registry(),
        StorageRegistry::new(store.authority.pubkey(), &data)
    );
    let mut read_only = store.zero_proof_update(0, ListId::Reader);
    read_only.accounts[1].is_writable = false;
    assert_eq!(
        store.send_as_authority(read_only),
        refusal(StorageError::ReadOnlyRegistry)
    );
    // The owner precedes the write flag and the write flag precedes the bytes.
    store.initialize_tracking();
    let stranger = Address::new_unique();
    for (registry, refused) in [
        (
            AccountMeta::new(stranger, false),
            StorageError::InvalidRegistry,
        ),
        (
            AccountMeta::new_readonly(stranger, false),
            StorageError::InvalidRegistry,
        ),
        (
            AccountMeta::new(store.tracking, false),
            StorageError::InvalidRegistry,
        ),
        (
            AccountMeta::new_readonly(store.tracking, false),
            StorageError::ReadOnlyRegistry,
        ),
    ] {
        let mut update = store.zero_proof_update(0, ListId::Reader);
        update.accounts[1] = registry;
        assert_eq!(store.send_as_authority(update), refusal(refused));
    }
}

#[test]
fn record_writes_apply_with_a_real_proof() {
    let mut store = Store::new();
    store.initialize(GRACE);
    store.send_as_authority(store.update(0)).unwrap();
    store.send_as_authority(store.update(1)).unwrap();
    assert_eq!(store.root(1), Err(StorageError::RootExpired));
    // The approval grant tightens nothing and keeps the block list root served.
    store.send_as_authority(store.update(2)).unwrap();
    assert_eq!(store.root(3), Ok(field(&store.proofs["update2"]["root"])));
    assert_eq!(store.root(2), Ok(field(&store.proofs["update1"]["root"])));
}

#[test]
fn a_block_list_addition_claimed_permissive_fails_the_real_proof() {
    let mut store = Store::new();
    store.initialize(GRACE);
    store.send_as_authority(store.update(0)).unwrap();
    let mut permissive = store.update(1);
    *permissive.data.last_mut().unwrap() = 0;
    assert_eq!(
        store.send_as_authority(permissive),
        refusal(StorageError::ProofVerificationFailed)
    );
}

#[test]
fn a_forged_root_fails_the_real_proof() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let mut forged = store.update(0);
    let root_end = forged.data.len() - 9;
    forged.data[root_end - 1] ^= 1;
    assert_eq!(
        store.send_as_authority(forged),
        refusal(StorageError::ProofVerificationFailed)
    );
    store.send_as_authority(store.update(0)).unwrap();
    assert_eq!(
        store.send_as_authority(store.update(0)),
        refusal(StorageError::RevisionChanged)
    );
}

/// The indexer projects every update through `StorageRegistry::update`.
#[test]
fn the_program_rotates_roots_as_the_indexer_projects_them() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let mut projected = store.registry();
    for revision in 0..3 {
        let slot = revision + 1;
        store.svm.warp_to_slot(slot);
        let instruction = store.update(revision);
        let data = StorageUpdateIxData::parse(&instruction.data[1..]).unwrap();
        projected.update(RootUpdate { slot, data: &data }).unwrap();
        store.send_as_authority(instruction).unwrap();
        assert_eq!(store.registry(), projected);
    }
}

fn private_key_refusal() -> StorageError {
    key_refusal(Some(RingCircuit::apply_records(1, ApplyMode::Private)))
}

#[test]
fn a_private_write_requires_a_registry_pinned_to_a_tracking_registry() {
    let mut store = Store::new();
    store.initialize(GRACE);
    store.initialize_tracking();
    let before = store.registry();
    assert_eq!(
        store.send_as_authority(store.private_update(store.registry)),
        refusal(StorageError::PrivateWriteWithoutTracking)
    );
    assert_eq!(store.registry(), before);
}

#[test]
fn a_private_write_refuses_a_missing_or_substituted_tracking_registry() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let registry = store.initialize_pinned(PRIVATE_ID, RING_ID);
    let before = store.svm.get_account(&registry).unwrap();
    // The pinned registry does not exist yet, nothing answers for its address.
    assert_eq!(
        store.send_as_authority(store.private_update(registry)),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    store.initialize_tracking();
    let mut missing = store.private_update(registry);
    missing.accounts.pop();
    assert_eq!(
        store.send_as_authority(missing),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    let mut substituted = store.private_update(registry);
    substituted.accounts[2].pubkey = store.registry;
    assert_eq!(
        store.send_as_authority(substituted),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    let mut extra = store.private_update(registry);
    extra
        .accounts
        .push(AccountMeta::new_readonly(store.registry, false));
    assert_eq!(
        store.send_as_authority(extra),
        refusal(StorageError::InvalidTrackingRegistry)
    );
    assert_eq!(store.svm.get_account(&registry).unwrap(), before);
}

#[test]
fn a_private_write_names_a_tracking_root_the_registry_serves() {
    let mut store = Store::new();
    let registry = store.initialize_pinned(PRIVATE_ID, RING_ID);
    store.initialize_tracking();
    let before = store.svm.get_account(&registry).unwrap();
    let mut unserved = store.private_update(registry);
    let mut data = StorageUpdateIxData::parse(&unserved.data[1..]).unwrap();
    data.tracking_revision = Some(Revision::from(5));
    unserved.data = [vec![tag::UPDATE], data.encode().unwrap()].concat();
    assert_eq!(
        store.send_as_authority(unserved),
        refusal(StorageError::RootExpired)
    );
    assert_eq!(store.svm.get_account(&registry).unwrap(), before);
}

#[test]
fn private_proof_failure_and_stale_revision_keep_the_root_and_floor() {
    let mut store = Store::new();
    let registry = store.initialize_pinned(PRIVATE_ID, RING_ID);
    store.initialize_tracking();
    let mut pinned: StorageRegistry =
        *bytemuck::from_bytes(&store.svm.get_account(&registry).unwrap().data);
    pinned.tracking_floor = Revision::from(4);
    store.seed(registry, bytemuck::bytes_of(&pinned));
    let before = store.svm.get_account(&registry).unwrap();
    assert_eq!(
        store.send_as_authority(store.private_update(registry)),
        refusal(private_key_refusal())
    );
    assert_eq!(store.svm.get_account(&registry).unwrap(), before);
    let mut stale = store.private_update(registry);
    let mut data = StorageUpdateIxData::parse(&stale.data[1..]).unwrap();
    data.revision = Revision::from(1);
    stale.data = [vec![tag::UPDATE], data.encode().unwrap()].concat();
    assert_eq!(
        store.send_as_authority(stale),
        refusal(StorageError::RevisionChanged)
    );
    assert_eq!(store.svm.get_account(&registry).unwrap(), before);
}

/// A public write reads no tracking registry, on a pinned source as on any other.
#[test]
fn public_writes_refuse_an_extra_tracking_account() {
    let mut store = Store::new();
    store.initialize(GRACE);
    let pinned = store.initialize_pinned(PRIVATE_ID, RING_ID);
    store.initialize_tracking();
    for registry in [store.registry, pinned] {
        let before = store.svm.get_account(&registry).unwrap();
        let mut instruction = store.zero_proof_update_of(registry, 0, ListId::Block);
        instruction
            .accounts
            .push(AccountMeta::new_readonly(store.tracking, false));
        assert_eq!(
            store.send_as_authority(instruction),
            refusal(StorageError::InvalidTrackingRegistry)
        );
        assert_eq!(
            store.send_as_authority(store.zero_proof_update_of(registry, 0, ListId::Block)),
            refusal(StorageError::ProofVerificationFailed)
        );
        assert_eq!(store.svm.get_account(&registry).unwrap(), before);
    }
}

/// Skips the checks `StorageUpdateIxData::encode` runs.
fn set_first_write_lists(instruction: &mut Instruction, bits: u64) {
    let write = 1 + 8 + 1;
    let lists = write + core::mem::offset_of!(RecordWriteData, lists);
    for field in [
        core::mem::offset_of!(WriteRecordsIxData, mask),
        core::mem::offset_of!(WriteRecordsIxData, value),
    ] {
        instruction.data[lists + field..lists + field + 8].copy_from_slice(&bits.to_le_bytes());
    }
}

/// The written masks alone decide whether the tracking revision is present, no flag names the mode.
#[test]
fn a_tracking_revision_follows_exactly_a_private_owner_write() {
    let mut store = Store::new();
    let registry = store.initialize_pinned(PRIVATE_ID, RING_ID);
    store.initialize_tracking();
    let before = store.svm.get_account(&registry).unwrap();
    for list in ListSet::PRIVATE_LISTS.iter() {
        let mut instruction = store.zero_proof_update_of(registry, 0, ListId::Block);
        set_first_write_lists(&mut instruction, list.record_bit());
        assert_eq!(
            store.send_as_authority(instruction),
            refusal(StorageError::InvalidInstructionData)
        );
    }
    let mut declared = store.private_update(registry);
    set_first_write_lists(&mut declared, ListId::Block.record_bit());
    assert_eq!(
        store.send_as_authority(declared),
        refusal(StorageError::InvalidInstructionData)
    );
    assert_eq!(store.svm.get_account(&registry).unwrap(), before);
}

#[test]
fn each_mode_reaches_its_own_apply_key() {
    let mut store = Store::new();
    let registry = store.initialize_pinned(PRIVATE_ID, RING_ID);
    store.initialize_tracking();
    let before = store.svm.get_account(&registry).unwrap();
    // The public key has a verifying key, the zero proof fails its pairing.
    assert_eq!(
        store.send_as_authority(store.zero_proof_update_of(registry, 0, ListId::Block)),
        refusal(StorageError::ProofVerificationFailed)
    );
    // The same write count with a private owner write looks up the private key instead.
    assert_eq!(
        store.send_as_authority(store.private_update(registry)),
        refusal(private_key_refusal())
    );
    assert_eq!(store.svm.get_account(&registry).unwrap(), before);
}

#[test]
fn private_allow_addition_preserves_root_history_while_denies_and_revokes_wipe_it() {
    let write_input = |old_lists: u64, list: ListId, present: bool| RecordWriteProofInput {
        entry: RecordWrite {
            member: [1; 32],
            mask: list.record_bit(),
            value: if present { list.record_bit() } else { 0 },
            mint_policy: None,
        },
        exists: old_lists != 0,
        old_next: [0; 32],
        old_lists,
        old_mint_policy: MintPolicy::EMPTY,
        slot: QuadPath::default(),
        low: MemberRecord::default(),
        low_path: QuadPath::default(),
    };
    assert!(!write_input(0, ListId::PrivateAllow, true).restricts());
    assert!(write_input(
        ListId::PrivateAllow.record_bit(),
        ListId::PrivateAllow,
        false
    )
    .restricts());
    assert!(write_input(0, ListId::PrivateBlock, true).restricts());
    assert!(write_input(0, ListId::PrivateFrozen, true).restricts());

    let mut store = Store::new();
    let registry_address = store.initialize_pinned(PRIVATE_ID, RING_ID);
    store.initialize_tracking();
    let mut projected: StorageRegistry =
        *bytemuck::from_bytes(&store.svm.get_account(&registry_address).unwrap().data);
    let initial_root = projected.newest().hash;
    let apply_private = |registry: &mut StorageRegistry,
                         revision: u64,
                         slot: u64,
                         new_root: [u8; 32],
                         list: ListId,
                         present: bool,
                         restrictive: bool| {
        let write = RecordWriteData {
            member: [1; 32],
            lists: WriteRecordsIxData {
                mask: list.record_bit().to_le_bytes(),
                value: if present { list.record_bit() } else { 0 }.to_le_bytes(),
            },
            mint_policy: mint_policy_write(None),
        };
        let apply = ApplyRecordsIxData {
            new_root,
            new_next_index: 2u64.to_le_bytes(),
            restrictive: u8::from(restrictive),
            ..ApplyRecordsIxData::zeroed()
        };
        let data = StorageUpdateIxData {
            revision: revision.into(),
            writes: &[write],
            asset_writes: &[],
            tracking_revision: Some(Revision::default()),
            apply: &apply,
        };
        registry.update(RootUpdate { slot, data: &data }).unwrap();
    };

    apply_private(
        &mut projected,
        0,
        1,
        [2; 32],
        ListId::PrivateAllow,
        true,
        false,
    );
    assert_eq!(projected.root(Revision::from(0), 1), Ok(initial_root));
    assert_eq!(projected.root(Revision::from(1), 1), Ok([2; 32]));

    apply_private(
        &mut projected,
        1,
        2,
        [3; 32],
        ListId::PrivateAllow,
        false,
        true,
    );
    assert_eq!(
        projected.root(Revision::from(1), 2),
        Err(StorageError::RootExpired)
    );
    assert_eq!(projected.root(Revision::from(2), 2), Ok([3; 32]));

    apply_private(
        &mut projected,
        2,
        3,
        [4; 32],
        ListId::PrivateAllow,
        true,
        false,
    );
    assert_eq!(projected.root(Revision::from(2), 3), Ok([3; 32]));

    apply_private(
        &mut projected,
        3,
        4,
        [5; 32],
        ListId::PrivateBlock,
        true,
        true,
    );
    assert_eq!(
        projected.root(Revision::from(3), 4),
        Err(StorageError::RootExpired)
    );
}
