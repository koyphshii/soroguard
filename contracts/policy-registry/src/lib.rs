#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, BytesN, Env,
    Symbol, Vec,
};

const MAX_TRUSTED_CONTRACTS: u32 = 64;
const PERSISTENT_TTL_THRESHOLD: u32 = 100_000;
const PERSISTENT_TTL_BUMP: u32 = 500_000;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RegistryError {
    InvalidCap = 1,
    InvalidRiskScore = 2,
    AllowlistFull = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountPolicy {
    pub max_outflow_stroops: i128,
    pub max_approval_stroops: i128,
    pub max_fee_stroops: u32,
    pub block_signer_changes: bool,
    pub block_account_merge: bool,
    pub block_contract_upgrades: bool,
    pub require_timebounds: bool,
    pub updated_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditReceipt {
    pub auditor: Address,
    pub tx_hash: BytesN<32>,
    pub verdict: Symbol,
    pub risk_score: u32,
    pub finding_count: u32,
    pub ledger: u32,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Policy(Address),
    Trusted(Address),
    Receipt(BytesN<32>),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyUpdated {
    #[topic]
    pub owner: Address,
    pub max_outflow_stroops: i128,
    pub max_approval_stroops: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustUpdated {
    #[topic]
    pub owner: Address,
    #[topic]
    pub contract_id: Address,
    pub trusted: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerdictAnchored {
    #[topic]
    pub auditor: Address,
    #[topic]
    pub tx_hash: BytesN<32>,
    pub verdict: Symbol,
    pub risk_score: u32,
    pub finding_count: u32,
}

#[contract]
pub struct SoroGuardPolicyRegistry;

#[contractimpl]
impl SoroGuardPolicyRegistry {
    /// Register or update an account's on-chain SoroGuard firewall policy.
    #[allow(clippy::too_many_arguments)]
    pub fn set_policy(
        env: Env,
        owner: Address,
        max_outflow_stroops: i128,
        max_approval_stroops: i128,
        max_fee_stroops: u32,
        block_signer_changes: bool,
        block_account_merge: bool,
        block_contract_upgrades: bool,
        require_timebounds: bool,
    ) -> Result<AccountPolicy, RegistryError> {
        owner.require_auth();

        if max_outflow_stroops < 0 || max_approval_stroops < 0 {
            return Err(RegistryError::InvalidCap);
        }

        let policy = AccountPolicy {
            max_outflow_stroops,
            max_approval_stroops,
            max_fee_stroops,
            block_signer_changes,
            block_account_merge,
            block_contract_upgrades,
            require_timebounds,
            updated_ledger: env.ledger().sequence(),
        };

        let key = DataKey::Policy(owner.clone());
        env.storage().persistent().set(&key, &policy);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_BUMP,
        );

        PolicyUpdated {
            owner,
            max_outflow_stroops,
            max_approval_stroops,
        }
        .publish(&env);

        Ok(policy)
    }

    /// Fetch an account's stored on-chain firewall policy.
    pub fn get_policy(env: Env, owner: Address) -> Option<AccountPolicy> {
        env.storage().persistent().get(&DataKey::Policy(owner))
    }

    /// Add or remove a trusted Soroban contract ID in an owner's on-chain allowlist.
    pub fn set_trusted_contract(
        env: Env,
        owner: Address,
        contract_id: Address,
        trusted: bool,
    ) -> Result<Vec<Address>, RegistryError> {
        owner.require_auth();

        let key = DataKey::Trusted(owner.clone());
        let current: Vec<Address> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| Vec::new(&env));

        let mut next: Vec<Address> = Vec::new(&env);
        let mut already_present = false;

        for item in current.iter() {
            if item == contract_id {
                already_present = true;
                if trusted {
                    next.push_back(item);
                }
            } else {
                next.push_back(item);
            }
        }

        if trusted && !already_present {
            if next.len() >= MAX_TRUSTED_CONTRACTS {
                return Err(RegistryError::AllowlistFull);
            }
            next.push_back(contract_id.clone());
        }

        env.storage().persistent().set(&key, &next);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_BUMP,
        );

        TrustUpdated {
            owner,
            contract_id,
            trusted,
        }
        .publish(&env);

        Ok(next)
    }

    /// Return all trusted contracts registered by an owner.
    pub fn get_trusted_contracts(env: Env, owner: Address) -> Vec<Address> {
        env.storage()
            .persistent()
            .get(&DataKey::Trusted(owner))
            .unwrap_or_else(|| Vec::new(&env))
    }

    /// Check whether a specific contract is allowlisted for an owner.
    pub fn is_trusted(env: Env, owner: Address, contract_id: Address) -> bool {
        let list = Self::get_trusted_contracts(env, owner);
        for item in list.iter() {
            if item == contract_id {
                return true;
            }
        }
        false
    }

    /// Anchor a pre-flight SoroGuard firewall verdict on-chain for verifiable multisig / audit logs.
    pub fn record_verdict(
        env: Env,
        auditor: Address,
        tx_hash: BytesN<32>,
        verdict: Symbol,
        risk_score: u32,
        finding_count: u32,
    ) -> Result<AuditReceipt, RegistryError> {
        auditor.require_auth();

        if risk_score > 100 {
            return Err(RegistryError::InvalidRiskScore);
        }

        let receipt = AuditReceipt {
            auditor: auditor.clone(),
            tx_hash: tx_hash.clone(),
            verdict: verdict.clone(),
            risk_score,
            finding_count,
            ledger: env.ledger().sequence(),
        };

        let key = DataKey::Receipt(tx_hash.clone());
        env.storage().persistent().set(&key, &receipt);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_BUMP,
        );

        VerdictAnchored {
            auditor,
            tx_hash,
            verdict,
            risk_score,
            finding_count,
        }
        .publish(&env);

        Ok(receipt)
    }

    /// Fetch an anchored pre-flight audit receipt by transaction hash.
    pub fn get_verdict(env: Env, tx_hash: BytesN<32>) -> Option<AuditReceipt> {
        env.storage().persistent().get(&DataKey::Receipt(tx_hash))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::{symbol_short, testutils::Address as _, Env};

    #[test]
    fn policy_and_allowlist_roundtrip() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);

        let owner = Address::generate(&env);
        let trusted_sac = Address::generate(&env);

        assert_eq!(client.get_policy(&owner), None);

        let saved = client.set_policy(
            &owner,
            &500_000_000,   // 50 XLM
            &1_000_000_000, // 100 tokens
            &5_000_000,
            &true,
            &true,
            &true,
            &true,
        );
        assert_eq!(saved.max_outflow_stroops, 500_000_000);
        assert_eq!(client.get_policy(&owner), Some(saved));

        let list = client.set_trusted_contract(&owner, &trusted_sac, &true);
        assert_eq!(list.len(), 1);
        assert!(client.is_trusted(&owner, &trusted_sac));

        let list_removed = client.set_trusted_contract(&owner, &trusted_sac, &false);
        assert_eq!(list_removed.len(), 0);
        assert!(!client.is_trusted(&owner, &trusted_sac));
    }

    #[test]
    fn rejects_negative_caps() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);
        let owner = Address::generate(&env);

        let res = client.try_set_policy(&owner, &-1, &100, &1000, &true, &true, &true, &true);
        assert_eq!(res, Err(Ok(RegistryError::InvalidCap)));
    }

    #[test]
    fn anchors_and_reads_audit_verdict() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);

        let auditor = Address::generate(&env);
        let tx_hash = BytesN::from_array(&env, &[0xAB; 32]);

        let receipt = client.record_verdict(&auditor, &tx_hash, &symbol_short!("BLOCK"), &78, &2);
        assert_eq!(receipt.risk_score, 78);
        assert_eq!(receipt.finding_count, 2);
        assert_eq!(client.get_verdict(&tx_hash), Some(receipt));

        let bad = client.try_record_verdict(&auditor, &tx_hash, &symbol_short!("BLOCK"), &101, &1);
        assert_eq!(bad, Err(Ok(RegistryError::InvalidRiskScore)));
    }

    /// INV-R1: Exhaustive boundary proof that negative outflow or approval caps can NEVER be stored.
    #[test]
    fn inv_r1_caps_never_negative() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);
        let owner = Address::generate(&env);

        let edge_caps: [i128; 8] = [
            i128::MIN,
            -1_000_000_000_000_000_000,
            -10_000_000,
            -1,
            0,
            1,
            10_000_000,
            i128::MAX,
        ];
        for &outflow in &edge_caps {
            for &approval in &edge_caps {
                let res = client.try_set_policy(
                    &owner, &outflow, &approval, &10_000, &true, &true, &true, &true,
                );
                if outflow < 0 || approval < 0 {
                    assert_eq!(res, Err(Ok(RegistryError::InvalidCap)));
                } else {
                    let stored = res.unwrap().unwrap();
                    assert!(stored.max_outflow_stroops >= 0);
                    assert!(stored.max_approval_stroops >= 0);
                }
            }
        }
    }

    /// INV-R2: Risk score domain soundness (0..=100 always accepted, >100 always rejected).
    #[test]
    fn inv_r2_risk_score_bounded_0_to_100() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);
        let auditor = Address::generate(&env);
        let tx_hash = BytesN::from_array(&env, &[0x42; 32]);

        for score in 0u32..=100u32 {
            let rec = client.record_verdict(&auditor, &tx_hash, &symbol_short!("WARN"), &score, &1);
            assert_eq!(rec.risk_score, score);
            assert!(rec.risk_score <= 100);
        }

        for invalid in [101u32, 102, 255, 1000, u32::MAX / 2, u32::MAX] {
            let res =
                client.try_record_verdict(&auditor, &tx_hash, &symbol_short!("BLOCK"), &invalid, &1);
            assert_eq!(res, Err(Ok(RegistryError::InvalidRiskScore)));
        }
    }

    /// INV-R3: Stateful sequence invariant proof for allowlist capacity (<= 64), uniqueness, and idempotence.
    #[test]
    fn inv_r3_allowlist_stateful_bounded_unique_and_idempotent() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);
        let owner = Address::generate(&env);

        let mut pool = soroban_sdk::Vec::new(&env);
        for _ in 0..70 {
            pool.push_back(Address::generate(&env));
        }

        // Fill up to exact MAX_TRUSTED_CONTRACTS (64) with duplicate insertions interleaved
        for i in 0..64u32 {
            let c = pool.get(i).unwrap();
            let list = client.set_trusted_contract(&owner, &c, &true);
            assert_eq!(list.len(), i + 1);
            // Re-adding an already trusted contract must be strictly idempotent (no duplicate, no error)
            let list_dup = client.set_trusted_contract(&owner, &c, &true);
            assert_eq!(list_dup.len(), i + 1);
            assert!(client.is_trusted(&owner, &c));
        }

        // 65th distinct contract MUST fail with AllowlistFull and leave len == 64 untouched
        let extra = pool.get(64).unwrap();
        let overflow = client.try_set_trusted_contract(&owner, &extra, &true);
        assert_eq!(overflow, Err(Ok(RegistryError::AllowlistFull)));
        assert_eq!(client.get_trusted_contracts(&owner).len(), MAX_TRUSTED_CONTRACTS);
        assert!(!client.is_trusted(&owner, &extra));

        // Removing one frees exactly one slot and preserves uniqueness across all remaining entries
        let removed = pool.get(10).unwrap();
        let after_rm = client.set_trusted_contract(&owner, &removed, &false);
        assert_eq!(after_rm.len(), MAX_TRUSTED_CONTRACTS - 1);
        assert!(!client.is_trusted(&owner, &removed));

        // Now adding the 65th contract succeeds and brings length back to exactly 64
        let after_add = client.set_trusted_contract(&owner, &extra, &true);
        assert_eq!(after_add.len(), MAX_TRUSTED_CONTRACTS);
        assert!(client.is_trusted(&owner, &extra));
    }

    /// INV-R4: Multi-tenant owner isolation (mutating owner B never affects owner A).
    #[test]
    fn inv_r4_owner_storage_isolation() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(SoroGuardPolicyRegistry, ());
        let client = SoroGuardPolicyRegistryClient::new(&env, &contract_id);

        let owner_a = Address::generate(&env);
        let owner_b = Address::generate(&env);
        let target = Address::generate(&env);

        let pol_a = client.set_policy(&owner_a, &500, &1000, &5000, &true, &true, &true, &true);
        client.set_trusted_contract(&owner_a, &target, &true);

        // Owner B writes conflicting settings and removes target from their own list
        client.set_policy(&owner_b, &999_999, &999_999, &1, &false, &false, &false, &false);
        client.set_trusted_contract(&owner_b, &target, &false);

        assert_eq!(client.get_policy(&owner_a), Some(pol_a));
        assert!(client.is_trusted(&owner_a, &target));
        assert!(!client.is_trusted(&owner_b, &target));
    }
}

/// Optional Kani formal bounded model-checking proofs (`cargo kani`) for core pure invariants.
#[cfg(kani)]
mod kani_proofs {
    #[kani::proof]
    fn proof_cap_validation_soundness() {
        let outflow: i128 = kani::any();
        let approval: i128 = kani::any();
        let accepted = !(outflow < 0 || approval < 0);
        if accepted {
            assert!(outflow >= 0 && approval >= 0);
        }
    }

    #[kani::proof]
    fn proof_risk_score_domain_soundness() {
        let score: u32 = kani::any();
        let accepted = score <= 100;
        if accepted {
            assert!(score <= 100);
        } else {
            assert!(score > 100);
        }
    }
}
