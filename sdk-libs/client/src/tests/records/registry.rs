use custom_ring_interface::domain;
use solana_address::Address;
use spr_indexer_api::Hash;
use zolana_ring_keys::REDACTED;
use zolana_ring_policy::Member;

use crate::{
    rpc::GetListSaltResponse, OwnerListSalts, OwnerListTags, PrivateKeyKind, PrivateListMember,
    RingError,
};

const OWNER: Address = Address::new_from_array([0x11; 32]);
const LIST_SALT: [u8; 32] = [0x12; 32];
const OTHER_SALT: [u8; 32] = [0x1d; 32];

fn tags(list_tag: Option<[u8; 32]>) -> OwnerListTags {
    OwnerListTags {
        owner: OWNER,
        list_tag,
    }
}

fn salts(list_salt: Option<[u8; 32]>) -> OwnerListSalts {
    OwnerListSalts { list_salt }
}

#[test]
fn owner_list_salts_debug_redacts_list_salt() {
    let read = OwnerListSalts::from_response(&GetListSaltResponse {
        list_salt: Some(Hash(LIST_SALT)),
    });
    assert_eq!(read, salts(Some(LIST_SALT)));
    let rendered = format!("{read:?}");
    assert!(rendered.contains(REDACTED), "{rendered}");
    assert!(!rendered.contains(&format!("{LIST_SALT:?}")), "{rendered}");
}

#[test]
fn revocation_keys_return_enrolled_owner_or_empty_for_unenrolled() {
    let owner_tag = Member::owner_tag(OWNER.as_array()).unwrap();
    let member = *owner_tag.as_bytes();
    let list_tag = domain::list_tag(&LIST_SALT).unwrap();
    let enrolled = tags(Some(list_tag));

    let revoked = salts(Some(LIST_SALT))
        .revocation_members(&enrolled)
        .unwrap();
    assert_eq!(
        revoked,
        [PrivateListMember {
            member: Member::salted(&owner_tag, &LIST_SALT).unwrap(),
            kind: PrivateKeyKind::OwnerSalted,
            owner: OWNER,
        }]
    );
    assert!(matches!(
        salts(None).revocation_members(&enrolled),
        Err(RingError::ListSaltUnknown { member: refused }) if refused == member
    ));
    for list_salt in [OTHER_SALT, [0; 32]] {
        assert!(matches!(
            salts(Some(list_salt)).revocation_members(&enrolled),
            Err(RingError::ListSaltMismatch { member: refused }) if refused == member
        ));
    }
    for unenrolled_salts in [salts(Some(LIST_SALT)), salts(None)] {
        assert!(unenrolled_salts
            .revocation_members(&tags(None))
            .unwrap()
            .is_empty());
    }
}

#[test]
fn write_member_requires_enrolled_owner_with_matching_salt() {
    let owner_tag = Member::owner_tag(OWNER.as_array()).unwrap();
    let member = *owner_tag.as_bytes();
    let list_tag = domain::list_tag(&LIST_SALT).unwrap();

    let enrolled = salts(Some(LIST_SALT))
        .write_member(&tags(Some(list_tag)))
        .unwrap();
    assert_eq!(
        enrolled,
        PrivateListMember {
            member: Member::salted(&owner_tag, &LIST_SALT).unwrap(),
            kind: PrivateKeyKind::OwnerSalted,
            owner: OWNER,
        }
    );
    assert!(matches!(
        salts(Some(LIST_SALT)).write_member(&tags(None)),
        Err(RingError::SaltedOwnerUnregistered { member: refused }) if refused == member
    ));
    assert!(matches!(
        salts(None).write_member(&tags(Some(list_tag))),
        Err(RingError::ListSaltUnknown { member: refused }) if refused == member
    ));
    assert!(matches!(
        salts(Some(OTHER_SALT)).write_member(&tags(Some(list_tag))),
        Err(RingError::ListSaltMismatch { member: refused }) if refused == member
    ));
}
