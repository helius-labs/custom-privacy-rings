//! Exact-tag reads of the indexer, an output nobody can decrypt still occupies its tag.

use std::future::Future;

use solana_address::Address;
use spr_keypair::viewing_key::ViewTag;

use solana_signature::Signature;
use spr_client::TransactionEvents;
use spr_client::{
    rpc::{HistoryFilters, PaginationToken},
    AsyncRpc, ClientError, GetShieldedTransactionsByTagsResponse, IndexerRpcConfig,
    RingHistoryOptions, ShieldedTransaction,
};
use spr_indexer_api::PageRequest;

use crate::history::{HistoryPosition, RecoveryWindow};

const PAGE_LIMIT: u32 = spr_indexer_api::PAGE_LIMIT as u32;

/// Photon's refusal of a response above its size limit, as `ClientError::Indexer` prints it.
const RESPONSE_TOO_LARGE: &str = "code=Some(-32008)";

/// The indexer's cap on the tags or nullifiers one request names.
pub(crate) const TAGS_PER_REQUEST: usize = spr_indexer_api::PAGE_LIMIT as usize;

/// Rows of one history read and where the next read of the same query resumes.
#[derive(Clone, Debug)]
pub(crate) struct HistoryRows<T> {
    pub rows: Vec<T>,
    /// After the lowest chunk's terminal slot, a row above it may come back again.
    pub next: HistoryPosition,
}

#[must_use]
pub(crate) struct IndexerReads<'a, I: ?Sized> {
    indexer: &'a I,
    config: Option<IndexerRpcConfig>,
    /// Halved in place while a ring page is too large, the rest of the read asks for less.
    ring_page_limit: u32,
    through_slot: Option<u64>,
}

impl<'a, I: AsyncRpc + ?Sized> IndexerReads<'a, I> {
    pub(crate) fn configured(indexer: &'a I, config: Option<IndexerRpcConfig>) -> Self {
        Self {
            indexer,
            config,
            ring_page_limit: PAGE_LIMIT,
            through_slot: None,
        }
    }

    pub(crate) fn through(mut self, slot: u64) -> Self {
        self.through_slot = Some(slot);
        self
    }

    pub(crate) fn includes(&self, slot: u64) -> bool {
        self.through_slot.is_none_or(|end| slot <= end)
    }

    fn recovery_config(&self, window: RecoveryWindow) -> Option<IndexerRpcConfig> {
        let mut config = self.config.unwrap_or_default();
        config.require_slot = config.require_slot.max(window.target_slot);
        Some(config)
    }

    pub(crate) async fn recovery_ring_page(
        &mut self,
        ring: Address,
        window: RecoveryWindow,
    ) -> Result<(GetShieldedTransactionsByTagsResponse, u32), ClientError> {
        loop {
            let limit = self.ring_page_limit;
            let result = self
                .indexer
                .get_shielded_transactions_by_ring(
                    RingHistoryOptions {
                        ring_program_id: ring,
                        pagination_token: window.token,
                        limit: Some(limit),
                        filters: window.filters(),
                    },
                    self.recovery_config(window),
                )
                .await;
            match result {
                Ok(page) => return Ok((page, limit)),
                Err(ClientError::Indexer(message))
                    if limit > 1 && message.contains(RESPONSE_TOO_LARGE) =>
                {
                    self.ring_page_limit = limit / 2;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) async fn recovery_spend_page(
        &self,
        nullifiers: Vec<[u8; 32]>,
        window: RecoveryWindow,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        self.indexer
            .get_shielded_transactions_by_nullifiers(
                nullifiers,
                window.token,
                Some(PAGE_LIMIT),
                window.filters(),
                self.recovery_config(window),
            )
            .await
    }

    /// The transfers above `from` publishing a slot under one of `tags`.
    pub(crate) async fn tagged(
        &mut self,
        tags: &[ViewTag],
        from: HistoryPosition,
        origin: &(impl crate::FinalizedTransactionOrigin + ?Sized),
    ) -> Result<HistoryRows<ShieldedTransaction>, crate::AnonymousError> {
        let (indexer, config) = (self.indexer, self.config);
        let page = self
            .paged(Query::Tags, tags, from, |tags, token, filters| async move {
                indexer
                    .get_shielded_transactions_by_tags(
                        tags,
                        token,
                        Some(PAGE_LIMIT),
                        filters,
                        config,
                    )
                    .await
            })
            .await?;
        let mut rows = Vec::new();
        for mut group in page.rows {
            if group
                .events
                .iter()
                .any(|row| !Query::Tags.matches(tags, row))
            {
                let mut matched = false;
                for row in group
                    .events
                    .iter_mut()
                    .filter(|row| Query::Tags.matches(tags, row))
                {
                    if crate::origin::verify_finalized_event(origin, row)
                        .await
                        .map_err(|error| crate::AnonymousError::WalletOrigin(Box::new(error)))?
                        .is_some()
                    {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    continue;
                }
            }
            rows.extend(group.events);
        }
        Ok(HistoryRows {
            rows,
            next: page.next,
        })
    }

    pub(crate) async fn spends(
        &mut self,
        nullifiers: &[[u8; 32]],
    ) -> Result<Vec<ShieldedTransaction>, ClientError> {
        let (indexer, config) = (self.indexer, self.config);
        let transactions = self
            .paged(
                Query::Nullifiers,
                nullifiers,
                HistoryPosition::default(),
                |nullifiers, token, filters| async move {
                    indexer
                        .get_shielded_transactions_by_nullifiers(
                            nullifiers,
                            token,
                            Some(PAGE_LIMIT),
                            filters,
                            config,
                        )
                        .await
                },
            )
            .await?;
        Ok(transactions
            .rows
            .into_iter()
            .flat_map(|group| group.events)
            .collect())
    }

    /// Each chunk reads from `from` to a terminal page, `from` comes back unchanged with no chunk.
    async fn paged<F, Fut>(
        &mut self,
        query: Query,
        queried: &[[u8; 32]],
        from: HistoryPosition,
        fetch: F,
    ) -> Result<HistoryRows<TransactionEvents<ShieldedTransaction, Signature>>, ClientError>
    where
        F: Fn(Vec<[u8; 32]>, Option<PaginationToken>, HistoryFilters) -> Fut,
        Fut: Future<Output = Result<GetShieldedTransactionsByTagsResponse, ClientError>>,
    {
        let mut rows = Vec::new();
        let mut covered: Option<u64> = None;
        let mut filters = from.filters();
        filters.slot.lte = self.through_slot;
        if self
            .through_slot
            .is_some_and(|end| filters.slot.gt >= Some(end))
        {
            return Ok(HistoryRows { rows, next: from });
        }
        for chunk in queried.chunks(TAGS_PER_REQUEST) {
            let mut token = from.token();
            loop {
                let page = fetch(chunk.to_vec(), token, filters).await?;
                let request = PageRequest {
                    pagination_token: token,
                    limit: u64::from(PAGE_LIMIT),
                    filters,
                    min_context_slot: self.config.and_then(|config| config.require_slot),
                };
                query.validate(&page, &request, chunk)?;
                rows.extend(page.data);
                token = page.pagination_token;
                if token.is_none() {
                    let slot = self
                        .through_slot
                        .map_or(page.context.slot, |end| end.min(page.context.slot));
                    covered = Some(covered.map_or(slot, |previous| previous.min(slot)));
                    break;
                }
            }
        }
        Ok(HistoryRows {
            rows,
            next: covered.map_or(from, HistoryPosition::after_slot),
        })
    }
}

#[derive(Clone, Copy)]
enum Query {
    Tags,
    Nullifiers,
}

impl Query {
    fn matches(self, selector: &[[u8; 32]], row: &ShieldedTransaction) -> bool {
        match self {
            Self::Tags => {
                row.output_slots
                    .iter()
                    .any(|slot| selector.contains(&slot.view_tag))
                    || row
                        .messages
                        .iter()
                        .any(|message| selector.contains(&message.view_tag))
            }
            Self::Nullifiers => row.nullifiers.iter().any(|key| selector.contains(key)),
        }
    }

    fn validate(
        self,
        page: &GetShieldedTransactionsByTagsResponse,
        request: &PageRequest,
        selector: &[[u8; 32]],
    ) -> Result<(), ClientError> {
        page.validate_indexed(request)
            .map_err(|error| ClientError::Indexer(error.to_string()))?;
        for group in &page.data {
            group
                .validate_events(|row| (row.slot, row.tx_signature, row.event_index))
                .map_err(|error| ClientError::Indexer(error.to_string()))?;
            if !group.events.iter().any(|row| self.matches(selector, row)) {
                return Err(ClientError::Indexer(
                    "transaction does not match the wallet query".into(),
                ));
            }
        }
        Ok(())
    }
}

pub(crate) struct WalletIndex<'a, I: ?Sized, F> {
    pub indexer: &'a I,
    pub slot: u64,
    pub verify: F,
}

impl<I, F> WalletIndex<'_, I, F>
where
    I: spr_client::Rpc + ?Sized,
    F: Fn(&mut ShieldedTransaction) -> Result<bool, ClientError>,
{
    fn request(
        &self,
        token: Option<PaginationToken>,
        limit: Option<u32>,
        mut filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> PageRequest {
        filters.slot.lte = Some(filters.slot.lte.map_or(self.slot, |end| end.min(self.slot)));
        PageRequest {
            pagination_token: token,
            limit: u64::from(limit.unwrap_or(PAGE_LIMIT)),
            filters,
            min_context_slot: config.and_then(|config| config.require_slot),
        }
    }

    fn events(
        &self,
        query: Query,
        selector: Vec<[u8; 32]>,
        request: PageRequest,
        config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        let limit = Some(request.limit as u32);
        let mut page = match query {
            Query::Tags => self.indexer.get_shielded_transactions_by_tags(
                selector.clone(),
                request.pagination_token,
                limit,
                request.filters,
                config,
            )?,
            Query::Nullifiers => self.indexer.get_shielded_transactions_by_nullifiers(
                selector.clone(),
                request.pagination_token,
                limit,
                request.filters,
                config,
            )?,
        };
        query.validate(&page, &request, &selector)?;
        for group in &mut page.data {
            let mut verified = Vec::new();
            for mut row in std::mem::take(&mut group.events) {
                // A spend read keeps no sibling of the spending event.
                if matches!(query, Query::Nullifiers) && !query.matches(&selector, &row) {
                    continue;
                }
                if row.ring_program_id.is_none() || (self.verify)(&mut row)? {
                    verified.push(row);
                }
            }
            let ring_hit = verified
                .iter()
                .any(|row| row.ring_program_id.is_some() && query.matches(&selector, row));
            // Only a verified ring match admits an unmatched ring sibling.
            verified.retain(|row| ring_hit || row.ring_program_id.is_none());
            if verified.iter().any(|row| query.matches(&selector, row)) {
                group.events = verified;
            }
        }
        Ok(page)
    }
}

impl<I, F> spr_client::Rpc for WalletIndex<'_, I, F>
where
    I: spr_client::Rpc + ?Sized,
    F: Fn(&mut ShieldedTransaction) -> Result<bool, ClientError>,
{
    fn get_shielded_transactions_by_tags(
        &self,
        tags: Vec<[u8; 32]>,
        token: Option<PaginationToken>,
        limit: Option<u32>,
        filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        self.events(
            Query::Tags,
            tags,
            self.request(token, limit, filters, config),
            config,
        )
    }

    fn get_shielded_transactions_by_nullifiers(
        &self,
        nullifiers: Vec<[u8; 32]>,
        token: Option<PaginationToken>,
        limit: Option<u32>,
        filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        self.events(
            Query::Nullifiers,
            nullifiers,
            self.request(token, limit, filters, config),
            config,
        )
    }

    fn get_encrypted_utxos_by_tags(
        &self,
        tags: Vec<[u8; 32]>,
        token: Option<PaginationToken>,
        limit: Option<u32>,
        filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> Result<spr_client::GetEncryptedUtxosByTagsResponse, ClientError> {
        let request = self.request(token, limit, filters, config);
        let page = self.indexer.get_encrypted_utxos_by_tags(
            tags.clone(),
            token,
            limit,
            request.filters,
            config,
        )?;
        page.validate_indexed(&request)
            .map_err(|error| ClientError::Indexer(error.to_string()))?;
        for group in &page.data {
            group
                .validate_outputs(|output| (output.slot, output.tx_signature))
                .map_err(|error| ClientError::Indexer(error.to_string()))?;
            if !group
                .outputs
                .iter()
                .all(|output| tags.contains(&output.output_slot.view_tag))
            {
                return Err(ClientError::Indexer(
                    "output does not match the wallet query".into(),
                ));
            }
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use spr_client::{
        rpc::{Context, Page},
        OutputContext, OutputSlot, Rpc,
    };

    use super::*;

    const QUERIED: [u8; 32] = [7; 32];
    const RING: Address = Address::new_from_array([4; 32]);

    struct Served(Vec<ShieldedTransaction>);

    impl Served {
        fn page(&self) -> GetShieldedTransactionsByTagsResponse {
            Page {
                context: Context {
                    block_time: 0,
                    slot: 3,
                },
                output_tree_id: None,
                data: vec![TransactionEvents {
                    slot: 3,
                    signature: Signature::from([1; 64]),
                    events: self.0.clone(),
                }],
                pagination_token: None,
            }
        }
    }

    impl Rpc for Served {
        fn get_shielded_transactions_by_tags(
            &self,
            _tags: Vec<[u8; 32]>,
            _token: Option<PaginationToken>,
            _limit: Option<u32>,
            _filters: HistoryFilters,
            _config: Option<IndexerRpcConfig>,
        ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
            Ok(self.page())
        }

        fn get_shielded_transactions_by_nullifiers(
            &self,
            _nullifiers: Vec<[u8; 32]>,
            _token: Option<PaginationToken>,
            _limit: Option<u32>,
            _filters: HistoryFilters,
            _config: Option<IndexerRpcConfig>,
        ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
            Ok(self.page())
        }
    }

    /// One event of the served transaction, its tag and its nullifier the same bytes.
    fn event(event_index: u16, ring: Option<Address>, selector: [u8; 32]) -> ShieldedTransaction {
        ShieldedTransaction {
            slot: 3,
            tx_signature: Signature::from([1; 64]),
            event_index: Some(event_index),
            tx_viewing_pk: None,
            salt: None,
            output_slots: vec![OutputSlot {
                view_tag: selector,
                output_context: OutputContext {
                    hash: [event_index as u8; 32],
                    tree_id: 0,
                    leaf_index: u64::from(event_index),
                },
                payload: Vec::new(),
            }],
            messages: Vec::new(),
            nullifiers: vec![selector],
            proofless: false,
            ring_config: None,
            ring_program_id: ring,
        }
    }

    fn kept(rows: Vec<ShieldedTransaction>, query: Query) -> Vec<Option<u16>> {
        let index = WalletIndex {
            indexer: &Served(rows),
            slot: 3,
            verify: |_: &mut ShieldedTransaction| Ok(true),
        };
        let page = match query {
            Query::Tags => index.get_shielded_transactions_by_tags(
                vec![QUERIED],
                None,
                None,
                HistoryFilters::default(),
                None,
            ),
            Query::Nullifiers => index.get_shielded_transactions_by_nullifiers(
                vec![QUERIED],
                None,
                None,
                HistoryFilters::default(),
                None,
            ),
        };
        page.unwrap().data[0]
            .events
            .iter()
            .map(|row| row.event_index)
            .collect()
    }

    #[test]
    fn only_a_verified_ring_match_admits_an_unqueried_ring_sibling() {
        let sibling = event(0, Some(RING), [9; 32]);
        let decoy = event(1, None, QUERIED);
        assert_eq!(
            kept(vec![sibling.clone(), decoy], Query::Tags),
            [Some(1)],
            "a default-ring match licenses no ring sibling"
        );
        let hit = event(1, Some(RING), QUERIED);
        assert_eq!(
            kept(vec![sibling.clone(), hit.clone()], Query::Tags),
            [Some(0), Some(1)]
        );
        assert_eq!(
            kept(vec![sibling, hit], Query::Nullifiers),
            [Some(1)],
            "a spend read keeps no sibling"
        );
    }
}
