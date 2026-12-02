//! Each owner's active notes, sealed and keyed, a stolen database groups no note under an owner.
//!
//! A row enters with the commit that opens its note. The commit that spends the note writes the
//! spend slot on the row, and a later commit whose prior history slot covers that spend deletes it.
//! A read therefore touches the owner's live notes and the spends of at most one commit beyond the
//! history slot, and never a settled spend. A read selects one bounded range in note tag order and
//! opens only the rows of that range.
//! The writes run in the transaction of the page commit.

use hkdf::Hkdf;
use sea_orm::{ConnectionTrait, DbErr, QueryResult, Value};
use sha2::{Digest, Sha256};
use solana_address::Address;
use spr_keypair::X25519Keypair;
use zolana_ring_policy::Member;

use crate::{
    spent_index::{utxo_body, utxo_from_body, ProjectionCipher},
    utxos::{history_through, IndexedUtxo, LateProgress, OwnerPage, OwnerRange, PageDelta},
};
use ring_service_core::sql;

const INDEX_TAG_INFO: &[u8] = b"zolana/ring-rpc-owner-index";

/// Rows one query opens when a read walks an owner's whole range.
pub(crate) const OWNER_ROW_BATCH: usize = 512;

/// One domain per tagged value, a tag of one kind never equals a tag of another of the same bytes.
#[derive(Clone, Copy)]
#[repr(u8)]
enum TagDomain {
    Owner = 0,
    Utxo = 1,
    Nullifier = 2,
    OwnerHash = 3,
    ListKey = 4,
    SnapshotScope = 5,
    SnapshotMetadata = 6,
}

/// HKDF expand under the ring salt is the PRF, the tags of another ring or auditor never match.
pub(crate) struct IndexTags(Hkdf<Sha256>);

impl IndexTags {
    pub(crate) fn derive(auditor: &X25519Keypair, ring: Address) -> Self {
        Self(Hkdf::new(
            Some(ring.as_ref()),
            auditor.secret_bytes().as_slice(),
        ))
    }

    /// Finds a note row by its nullifier, the row names neither the nullifier nor its spend.
    pub(crate) fn nullifier_tag(&self, nullifier: &[u8; 32]) -> Result<[u8; 32], DbErr> {
        self.tag(TagDomain::Nullifier, nullifier)
    }

    /// Finds an enrollment by the owner hash a deposit capsule names.
    pub(crate) fn owner_hash_tag(&self, owner_hash: &[u8; 32]) -> Result<[u8; 32], DbErr> {
        self.tag(TagDomain::OwnerHash, owner_hash)
    }

    /// Finds an enrollment by the list key a salted write names.
    pub(crate) fn list_key_tag(&self, list_key: &[u8; 32]) -> Result<[u8; 32], DbErr> {
        self.tag(TagDomain::ListKey, list_key)
    }

    pub(crate) fn snapshot_scope(
        &self,
        principal: &[u8; 34],
        wallet: &Address,
    ) -> Result<[u8; 32], DbErr> {
        let mut hash = Sha256::new();
        hash.update(principal);
        hash.update(wallet.as_ref());
        self.tag(TagDomain::SnapshotScope, &hash.finalize().into())
    }

    pub(crate) fn snapshot_metadata(&self, id: &[u8; 32]) -> Result<[u8; 32], DbErr> {
        self.tag(TagDomain::SnapshotMetadata, id)
    }

    pub(crate) fn owner_tag(&self, member: &[u8; 32]) -> Result<[u8; 32], DbErr> {
        self.tag(TagDomain::Owner, member)
    }

    fn tag(&self, domain: TagDomain, value: &[u8; 32]) -> Result<[u8; 32], DbErr> {
        let mut tag = [0; 32];
        self.0
            .expand_multi_info(&[INDEX_TAG_INFO, &[domain as u8], value], &mut tag)
            .map_err(|_| DbErr::Custom("owner index tag is unusable".into()))?;
        Ok(tag)
    }
}

/// The UTXO tag keys the cipher, a row moved to another UTXO tag fails to decrypt.
fn encrypt_owner_utxo_row(
    cipher: &ProjectionCipher,
    utxo_tag: &[u8; 32],
    indexed: &IndexedUtxo,
) -> Result<Vec<u8>, DbErr> {
    cipher.encrypt(
        utxo_tag,
        &[indexed.commitment.as_slice(), &utxo_body(&indexed.utxo)].concat(),
    )
}

/// Every change of one page, inside the caller's transaction.
#[must_use]
pub(crate) struct OwnerUtxoWrites<'a> {
    pub ring: Address,
    pub cipher: &'a ProjectionCipher,
    pub delta: &'a PageDelta,
}

impl OwnerUtxoWrites<'_> {
    pub(crate) async fn write(self, db: &impl ConnectionTrait) -> Result<(), DbErr> {
        let Self {
            ring,
            cipher,
            delta,
        } = self;
        let ring_value = || sql::bytes(ring.as_ref());
        // 1. Each changed UTXO takes its whole row, its spend slot set once a published row names it.
        for change in delta.owner_changes() {
            let utxo_tag = cipher.tags.tag(TagDomain::Utxo, &change.utxo.commitment)?;
            let owner_tag = cipher.tags.tag(TagDomain::Owner, &change.member)?;
            let spent_slot = match change.utxo.spent_at {
                Some(slot) => sql::integer(slot)?,
                None => Value::BigInt(None),
            };
            sql::Query::new(
                "INSERT INTO owner_notes(ring,owner_tag,note_tag,sealed,spent_slot) \
                 VALUES($1,$2,$3,$4,$5) ON CONFLICT(ring,owner_tag,note_tag) DO UPDATE SET \
                 sealed=excluded.sealed,spent_slot=excluded.spent_slot",
                vec![
                    ring_value(),
                    sql::bytes(&owner_tag),
                    sql::bytes(&utxo_tag),
                    encrypt_owner_utxo_row(cipher, &utxo_tag, &change.utxo)?.into(),
                    spent_slot,
                ],
            )
            .execute(db)
            .await?;
        }
        // 2. The history slot before the page bounds the deletion, a read holding that slot or a
        //    later one never counts the change of a note it no longer finds.
        sql::Query::new(
            "DELETE FROM owner_notes WHERE ring=$1 AND spent_slot<=$2",
            vec![ring_value(), sql::integer(delta.prune_through())?],
        )
        .execute(db)
        .await?;
        // 3. A late owner keeps its pending row until a page derives its last note. The resume tag
        //    lets a restart continue past the notes a committed page derived.
        for (owner, progress) in delta.derived_owners() {
            let member = Member::owner_tag(owner)
                .map_err(|_| DbErr::Custom("owner tag is invalid".into()))?;
            let member = sql::bytes(member.as_bytes());
            let query = match progress {
                LateProgress::Done => sql::Query::new(
                    "DELETE FROM pending_derivations WHERE ring=$1 AND member=$2",
                    vec![ring_value(), member],
                ),
                LateProgress::After(tag) => sql::Query::new(
                    "UPDATE pending_derivations SET after_tag=$3 WHERE ring=$1 AND member=$2",
                    vec![ring_value(), member, sql::bytes(tag)],
                ),
            };
            query.execute(db).await?;
        }
        Ok(())
    }
}

/// One owner's rows past `range.after` in tag order, the cursor of a wallet page.
#[must_use]
pub(crate) struct OwnerUtxoPage<'a> {
    pub ring: Address,
    pub cipher: &'a ProjectionCipher,
    pub range: OwnerRange,
}

impl OwnerUtxoPage<'_> {
    /// Decrypts `range.limit` rows at most, the extra row sets `more` without decrypting.
    pub(crate) async fn read(&self, db: &impl ConnectionTrait) -> Result<OwnerPage, DbErr> {
        let OwnerRange {
            member,
            after,
            limit,
        } = self.range;
        let owner_tag = self.cipher.tags.tag(TagDomain::Owner, &member)?;
        let mut values = vec![
            sql::bytes(self.ring.as_ref()),
            sql::bytes(&owner_tag),
            sql::count(limit.saturating_add(1))?,
        ];
        let after_clause = match after {
            Some(tag) => {
                values.push(sql::bytes(&tag));
                " AND note_tag>$4"
            }
            None => "",
        };
        let rows = sql::Query::new(
            format!(
                "SELECT note_tag,sealed,spent_slot FROM owner_notes WHERE ring=$1 AND \
                 owner_tag=$2{after_clause} ORDER BY note_tag LIMIT $3"
            ),
            values,
        )
        .all(db)
        .await?;
        self.decode_page(&rows)
    }

    pub(crate) fn decode_page(&self, rows: &[QueryResult]) -> Result<OwnerPage, DbErr> {
        Ok(OwnerPage {
            more: rows.len() > self.range.limit,
            utxos: rows
                .iter()
                .take(self.range.limit)
                .map(|row| self.decrypt(row, &self.range.member))
                .collect::<Result<_, _>>()?,
        })
    }

    pub(crate) fn decrypt(
        &self,
        row: &QueryResult,
        member: &[u8; 32],
    ) -> Result<IndexedUtxo, DbErr> {
        let Self { cipher, .. } = self;
        let moved = || DbErr::Custom("owner utxo row names another utxo or owner".into());
        let utxo_tag: [u8; 32] = sql::read_bytes(row, "note_tag")?;
        #[cfg(any(test, feature = "test-fixtures"))]
        DECRYPTED_ROWS.with(|decrypted| decrypted.set(decrypted.get() + 1));
        let body = cipher.decrypt(&utxo_tag, &row.try_get::<Vec<u8>>("", "sealed")?)?;
        let (commitment, utxo) = body.split_at_checked(32).ok_or_else(moved)?;
        let commitment = <[u8; 32]>::try_from(commitment).map_err(|_| moved())?;
        let utxo = utxo_from_body(utxo)?;
        // A row copied under another owner tag decrypts, its body still names the first owner.
        let owner = Member::owner_tag(&utxo.utxo.owner_key).map_err(|_| moved())?;
        if cipher.tags.tag(TagDomain::Utxo, &commitment)? != utxo_tag || owner.as_bytes() != member
        {
            return Err(moved());
        }
        let spent_at = sql::read_optional_integer(row, "spent_slot")?;
        Ok(IndexedUtxo {
            key: utxo_tag,
            commitment,
            utxo,
            spent_at,
        })
    }
}

/// The history slot as the snapshot's checkpoint and its first unread frame hold it.
pub(crate) async fn snapshot_history_through(
    db: &impl ConnectionTrait,
    ring: Address,
) -> Result<u64, DbErr> {
    let query = |select: &str| sql::Query::new(select, vec![sql::bytes(ring.as_ref())]);
    let checkpoint = query("SELECT through_slot FROM spend_checkpoints WHERE ring=$1")
        .one(db)
        .await?
        .map(|row| sql::read_integer(&row, "through_slot"))
        .transpose()?;
    let first_unread = query("SELECT MIN(slot) AS slot FROM spend_unread_frames WHERE ring=$1")
        .one(db)
        .await?
        .map(|row| sql::read_optional_integer(&row, "slot"))
        .transpose()?
        .flatten();
    Ok(history_through(first_unread, checkpoint.unwrap_or(0)))
}

#[cfg(any(test, feature = "test-fixtures"))]
thread_local! {
    /// Rows `OwnerUtxoPage` decrypted on the current thread.
    pub static DECRYPTED_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
