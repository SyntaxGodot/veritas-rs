use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DELEGATION_DEPTH: usize = 8;
const MAX_SCOPES: usize = 64;
const MAX_IDENTIFIER_LENGTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Delegation {
    delegation_id: String,
    parent_id: String,
    issuer_key: String,
    delegate_key: String,
    scopes: Vec<String>,
    issued_at: u64,
    expires_at: u64,
    depth: usize,
    enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DelegationDecision {
    Accepted,
    Rejected,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DelegationError {
    EmptyIdentifier,
    InvalidIdentifier,
    DuplicateIdentifier,
    InvalidValidityPeriod,
    FutureIssuance,
    Expired,
    TooManyScopes,
    InvalidScope,
    ScopeEscalation,
    ExcessiveDepth,
    ParentNotFound,
    IssuerMismatch,
    CycleDetected,
    Disabled,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LENGTH
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
        })
}

fn valid_scope(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LENGTH
        && !value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains('\\')
        && !value.split('/').any(|part| {
            part.is_empty() || part == "." || part == ".."
        })
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.' | b'/')
        })
}

fn scope_covers(parent: &str, child: &str) -> bool {
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn validate_delegation(
    delegation: &Delegation,
    parent: Option<&Delegation>,
    now: u64,
) -> Result<(), DelegationError> {
    if delegation.delegation_id.is_empty()
        || delegation.issuer_key.is_empty()
        || delegation.delegate_key.is_empty()
    {
        return Err(DelegationError::EmptyIdentifier);
    }

    if !valid_identifier(&delegation.delegation_id)
        || !valid_identifier(&delegation.issuer_key)
        || !valid_identifier(&delegation.delegate_key)
        || (!delegation.parent_id.is_empty()
            && !valid_identifier(&delegation.parent_id))
    {
        return Err(DelegationError::InvalidIdentifier);
    }

    if delegation.issued_at == 0
        || delegation.expires_at <= delegation.issued_at
    {
        return Err(DelegationError::InvalidValidityPeriod);
    }

    if delegation.issued_at > now {
        return Err(DelegationError::FutureIssuance);
    }

    if delegation.expires_at <= now {
        return Err(DelegationError::Expired);
    }

    if delegation.scopes.len() > MAX_SCOPES {
        return Err(DelegationError::TooManyScopes);
    }

    if delegation.scopes.is_empty()
        || delegation.scopes.iter().any(|scope| !valid_scope(scope))
    {
        return Err(DelegationError::InvalidScope);
    }

    if delegation.depth > MAX_DELEGATION_DEPTH {
        return Err(DelegationError::ExcessiveDepth);
    }

    if !delegation.enabled {
        return Err(DelegationError::Disabled);
    }

    match parent {
        None => {
            if !delegation.parent_id.is_empty() {
                return Err(DelegationError::ParentNotFound);
            }

            if delegation.depth != 0 {
                return Err(DelegationError::ExcessiveDepth);
            }
        }
        Some(parent) => {
            if delegation.parent_id != parent.delegation_id {
                return Err(DelegationError::ParentNotFound);
            }

            if delegation.issuer_key != parent.delegate_key {
                return Err(DelegationError::IssuerMismatch);
            }

            if delegation.depth != parent.depth + 1 {
                return Err(DelegationError::ExcessiveDepth);
            }

            if delegation.depth > MAX_DELEGATION_DEPTH {
                return Err(DelegationError::ExcessiveDepth);
            }

            for child_scope in &delegation.scopes {
                if !parent
                    .scopes
                    .iter()
                    .any(|parent_scope| {
                        scope_covers(parent_scope, child_scope)
                    })
                {
                    return Err(DelegationError::ScopeEscalation);
                }
            }

            if delegation.expires_at > parent.expires_at {
                return Err(DelegationError::InvalidValidityPeriod);
            }
        }
    }

    Ok(())
}

fn validate_chain(
    chain: &[Delegation],
    now: u64,
) -> Result<(), DelegationError> {
    if chain.is_empty() {
        return Err(DelegationError::ParentNotFound);
    }

    let mut identifiers = BTreeSet::new();

    for item in chain {
        if !identifiers.insert(item.delegation_id.as_str()) {
            return Err(DelegationError::DuplicateIdentifier);
        }
    }

    let mut parent: Option<&Delegation> = None;

    for item in chain {
        validate_delegation(item, parent, now)?;
        parent = Some(item);
    }

    Ok(())
}

fn effective_scopes(chain: &[Delegation]) -> BTreeSet<String> {
    let mut result = BTreeSet::new();

    let Some(leaf) = chain.last() else {
        return result;
    };

    for scope in &leaf.scopes {
        result.insert(scope.clone());
    }

    result
}

fn delegation_decision(
    chain: &[Delegation],
    requested_scope: &str,
    now: u64,
) -> DelegationDecision {
    if !valid_scope(requested_scope) {
        return DelegationDecision::Rejected;
    }

    if validate_chain(chain, now).is_err() {
        return DelegationDecision::Indeterminate;
    }

    let Some(leaf) = chain.last() else {
        return DelegationDecision::Indeterminate;
    };

    if leaf
        .scopes
        .iter()
        .any(|scope| scope_covers(scope, requested_scope))
    {
        DelegationDecision::Accepted
    } else {
        DelegationDecision::Rejected
    }
}

fn root_delegation() -> Delegation {
    Delegation {
        delegation_id: "root-delegation".to_string(),
        parent_id: String::new(),
        issuer_key: "root-key".to_string(),
        delegate_key: "intermediate-key".to_string(),
        scopes: vec!["research".to_string()],
        issued_at: 100,
        expires_at: 1000,
        depth: 0,
        enabled: true,
    }
}

fn child_delegation() -> Delegation {
    Delegation {
        delegation_id: "child-delegation".to_string(),
        parent_id: "root-delegation".to_string(),
        issuer_key: "intermediate-key".to_string(),
        delegate_key: "research-key".to_string(),
        scopes: vec!["research/artifacts".to_string()],
        issued_at: 200,
        expires_at: 900,
        depth: 1,
        enabled: true,
    }
}

#[test]
fn valid_root_delegation_is_accepted() {
    let root = root_delegation();

    assert_eq!(
        validate_delegation(&root, None, 300),
        Ok(())
    );
}

#[test]
fn valid_child_delegation_is_accepted() {
    let root = root_delegation();
    let child = child_delegation();

    assert_eq!(
        validate_delegation(&child, Some(&root), 300),
        Ok(())
    );
}

#[test]
fn valid_chain_is_accepted() {
    let chain = vec![root_delegation(), child_delegation()];

    assert_eq!(validate_chain(&chain, 300), Ok(()));
}

#[test]
fn empty_delegation_identifier_is_rejected() {
    let mut child = child_delegation();
    child.delegation_id.clear();

    assert_eq!(
        validate_delegation(
            &child,
            Some(&root_delegation()),
            300
        ),
        Err(DelegationError::EmptyIdentifier)
    );
}

#[test]
fn malformed_identifier_is_rejected() {
    let mut child = child_delegation();
    child.delegate_key = "../attacker".to_string();

    assert_eq!(
        validate_delegation(
            &child,
            Some(&root_delegation()),
            300
        ),
        Err(DelegationError::InvalidIdentifier)
    );
}

#[test]
fn missing_parent_is_rejected() {
    let child = child_delegation();

    assert_eq!(
        validate_delegation(&child, None, 300),
        Err(DelegationError::ParentNotFound)
    );
}

#[test]
fn incorrect_parent_identifier_is_rejected() {
    let root = root_delegation();
    let mut child = child_delegation();
    child.parent_id = "different-parent".to_string();

    assert_eq!(
        validate_delegation(&child, Some(&root), 300),
        Err(DelegationError::ParentNotFound)
    );
}

#[test]
fn issuer_must_match_parent_delegate() {
    let root = root_delegation();
    let mut child = child_delegation();
    child.issuer_key = "unrelated-key".to_string();

    assert_eq!(
        validate_delegation(&child, Some(&root), 300),
        Err(DelegationError::IssuerMismatch)
    );
}

#[test]
fn child_cannot_expand_parent_scope() {
    let root = root_delegation();
    let mut child = child_delegation();
    child.scopes = vec!["administration".to_string()];

    assert_eq!(
        validate_delegation(&child, Some(&root), 300),
        Err(DelegationError::ScopeEscalation)
    );
}

#[test]
fn parent_scope_boundary_is_respected() {
    assert!(scope_covers("research", "research/artifacts"));
    assert!(scope_covers("research", "research"));
    assert!(!scope_covers("research", "researcher"));
}

#[test]
fn parent_cannot_delegate_beyond_its_expiration() {
    let root = root_delegation();
    let mut child = child_delegation();
    child.expires_at = 1100;

    assert_eq!(
        validate_delegation(&child, Some(&root), 300),
        Err(DelegationError::InvalidValidityPeriod)
    );
}

#[test]
fn expired_delegation_is_rejected() {
    let root = root_delegation();

    assert_eq!(
        validate_delegation(&root, None, 1000),
        Err(DelegationError::Expired)
    );
}

#[test]
fn future_issued_delegation_is_rejected() {
    let mut root = root_delegation();
    root.issued_at = 500;

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::FutureIssuance)
    );
}

#[test]
fn invalid_time_interval_is_rejected() {
    let mut root = root_delegation();
    root.expires_at = root.issued_at;

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::InvalidValidityPeriod)
    );
}

#[test]
fn excessive_depth_is_rejected() {
    let mut root = root_delegation();
    root.depth = MAX_DELEGATION_DEPTH + 1;

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::ExcessiveDepth)
    );
}

#[test]
fn incorrect_child_depth_is_rejected() {
    let root = root_delegation();
    let mut child = child_delegation();
    child.depth = 3;

    assert_eq!(
        validate_delegation(&child, Some(&root), 300),
        Err(DelegationError::ExcessiveDepth)
    );
}

#[test]
fn disabled_delegation_is_rejected() {
    let mut root = root_delegation();
    root.enabled = false;

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::Disabled)
    );
}

#[test]
fn empty_scope_list_is_rejected() {
    let mut root = root_delegation();
    root.scopes.clear();

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::InvalidScope)
    );
}

#[test]
fn path_traversal_scope_is_rejected() {
    let mut root = root_delegation();
    root.scopes = vec!["research/../../admin".to_string()];

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::InvalidScope)
    );
}

#[test]
fn too_many_scopes_are_rejected() {
    let mut root = root_delegation();
    root.scopes = (0..=MAX_SCOPES)
        .map(|index| format!("scope-{index}"))
        .collect();

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::TooManyScopes)
    );
}

#[test]
fn duplicate_delegation_ids_are_rejected() {
    let root = root_delegation();
    let mut child = child_delegation();
    child.delegation_id = root.delegation_id.clone();

    assert_eq!(
        validate_chain(&[root, child], 300),
        Err(DelegationError::DuplicateIdentifier)
    );
}

#[test]
fn requested_scope_inside_delegation_is_accepted() {
    let chain = vec![root_delegation(), child_delegation()];

    assert_eq!(
        delegation_decision(
            &chain,
            "research/artifacts/model",
            300
        ),
        DelegationDecision::Accepted
    );
}

#[test]
fn requested_scope_outside_delegation_is_rejected() {
    let chain = vec![root_delegation(), child_delegation()];

    assert_eq!(
        delegation_decision(
            &chain,
            "administration",
            300
        ),
        DelegationDecision::Rejected
    );
}

#[test]
fn invalid_chain_produces_indeterminate_decision() {
    let mut child = child_delegation();
    child.issuer_key = "wrong-key".to_string();

    let chain = vec![root_delegation(), child];

    assert_eq!(
        delegation_decision(
            &chain,
            "research/artifacts",
            300
        ),
        DelegationDecision::Indeterminate
    );
}

#[test]
fn empty_chain_is_indeterminate() {
    assert_eq!(
        delegation_decision(&[], "research", 300),
        DelegationDecision::Indeterminate
    );
}

#[test]
fn invalid_requested_scope_is_rejected() {
    let chain = vec![root_delegation()];

    assert_eq!(
        delegation_decision(&chain, "../private", 300),
        DelegationDecision::Rejected
    );
}

#[test]
fn effective_scopes_are_deterministically_ordered() {
    let mut root = root_delegation();
    root.scopes = vec![
        "research".to_string(),
        "research/metadata".to_string(),
    ];

    let scopes = effective_scopes(&[root]);

    let ordered: Vec<String> = scopes.into_iter().collect();

    assert_eq!(
        ordered,
        vec![
            "research".to_string(),
            "research/metadata".to_string(),
        ]
    );
}

#[test]
fn serialization_roundtrip_preserves_delegation() {
    let original = child_delegation();

    let encoded = serde_json::to_vec(&original).unwrap();
    let decoded: Delegation =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn repeated_chain_validation_is_deterministic() {
    let chain = vec![root_delegation(), child_delegation()];

    assert_eq!(
        validate_chain(&chain, 300),
        validate_chain(&chain, 300)
    );
}

#[test]
fn unrelated_scope_prefix_is_not_authorized() {
    assert!(!scope_covers("research", "researcher/private"));
}

#[test]
fn root_delegation_cannot_claim_nonzero_depth() {
    let mut root = root_delegation();
    root.depth = 1;

    assert_eq!(
        validate_delegation(&root, None, 300),
        Err(DelegationError::ExcessiveDepth)
    );
}
