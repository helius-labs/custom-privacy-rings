//! The upgradeable loader's ProgramData account.

use solana_account::Account;
use solana_address::Address;
use solana_loader_v3_interface::state::UpgradeableLoaderState;
use solana_sdk_ids::bpf_loader_upgradeable;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramData {
    /// The slot of the last deploy or upgrade.
    pub slot: u64,
    /// `None` for an immutable program.
    pub upgrade_authority: Option<Address>,
    /// Bytes the program can grow into without an extend.
    pub capacity: usize,
}

/// `None` for an account the upgradeable loader does not own as ProgramData.
pub fn program_data(account: &Account) -> Option<ProgramData> {
    let metadata_len = UpgradeableLoaderState::size_of_programdata_metadata();
    if account.owner != bpf_loader_upgradeable::ID || account.data.len() < metadata_len {
        return None;
    }
    let UpgradeableLoaderState::ProgramData {
        slot,
        upgrade_authority_address,
    } = wincode::deserialize(&account.data).ok()?
    else {
        return None;
    };
    Some(ProgramData {
        slot,
        upgrade_authority: upgrade_authority_address
            .filter(|authority| *authority != Address::default()),
        capacity: account.data.len() - metadata_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(owner: Address, data: Vec<u8>) -> Account {
        Account {
            lamports: 1,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        }
    }

    fn header(slot: u64, authority: Option<[u8; 32]>) -> Vec<u8> {
        let state = UpgradeableLoaderState::ProgramData {
            slot,
            upgrade_authority_address: authority.map(Address::new_from_array),
        };
        let mut data = wincode::serialize(&state).expect("program data state");
        data.resize(UpgradeableLoaderState::size_of_programdata_metadata(), 0);
        data
    }

    #[test]
    fn reads_the_slot_authority_and_capacity() {
        let mut data = header(7, Some([6; 32]));
        data.extend([0; 100]);
        assert_eq!(
            program_data(&account(bpf_loader_upgradeable::ID, data)),
            Some(ProgramData {
                slot: 7,
                upgrade_authority: Some(Address::new_from_array([6; 32])),
                capacity: 100,
            })
        );
        let immutable = program_data(&account(bpf_loader_upgradeable::ID, header(9, None)));
        assert_eq!(immutable.map(|data| data.upgrade_authority), Some(None));
    }

    #[test]
    fn normalizes_zero_authority_to_none() {
        let mut data = header(11, Some([0; 32]));
        data.extend([0; 64]);
        assert_eq!(
            program_data(&account(bpf_loader_upgradeable::ID, data)),
            Some(ProgramData {
                slot: 11,
                upgrade_authority: None,
                capacity: 64,
            })
        );
    }

    #[test]
    fn refuses_another_owner_tag_or_option() {
        let valid = header(7, Some([6; 32]));
        assert_eq!(
            program_data(&account(Address::new_from_array([1; 32]), valid.clone())),
            None
        );
        let mut program = valid.clone();
        program[0] = 2;
        assert_eq!(
            program_data(&account(bpf_loader_upgradeable::ID, program)),
            None
        );
        let mut option = valid.clone();
        option[12] = 2;
        assert_eq!(
            program_data(&account(bpf_loader_upgradeable::ID, option)),
            None
        );
        assert_eq!(
            program_data(&account(bpf_loader_upgradeable::ID, valid[..20].to_vec())),
            None
        );
        let short_none = wincode::serialize(&UpgradeableLoaderState::ProgramData {
            slot: 9,
            upgrade_authority_address: None,
        })
        .expect("short state");
        assert_eq!(
            program_data(&account(bpf_loader_upgradeable::ID, short_none)),
            None
        );
    }
}
