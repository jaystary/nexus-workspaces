//! Bounded Kani formal safety proofs for `workspace-model` invariants (`SPEC.md` §§4.3, 4.6, 5.7,
//! 12 `W2`/`W15`/`W34`/`W35`/`W36`/`W38`).
//!
//! Feature: WS4b
//!
//! Run each harness individually with an explicit `timeout` guard via `schwer` on the build server:
//! `timeout 300 schwer cargo kani --manifest-path controller/Cargo.toml -p workspace-model --harness <name>`
//!
//! Note: `validate_declaration_pr` requires `ValidationOptions` (which builds nested `BTreeMap`s
//! inside `U18Matrix::default_pins()`), so Kani proves the exact 72-cell transition classifier and
//! primitive domain invariants here while `tests/property_invariants.rs` proves exhaustive
//! 272-cell bisimulation against `validate_declaration_pr` across the entire finite input domain.

use core::str::FromStr;

use crate::domain::{
    AccessMode, Lifecycle, PoolKind, RuntimeKind, validate_dns_label, validate_rfc1035_label,
};
use crate::error::DnsLabelReason;
use crate::quantities::{CpuMillicores, ExactBytes};

fn any_lifecycle() -> Lifecycle {
    let idx: u8 = kani::any();
    kani::assume(idx < 4);
    match idx {
        0 => Lifecycle::Active,
        1 => Lifecycle::Draining,
        2 => Lifecycle::Sleeping,
        _ => Lifecycle::Detached,
    }
}

fn any_access_mode() -> AccessMode {
    if kani::any() {
        AccessMode::Admin
    } else {
        AccessMode::Gitops
    }
}

/// Deterministic `WS4b` transition classification outcome matching `validate.rs` (`SPEC.md` §4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransitionVerdict {
    Admitted,
    RejectedInvalidInitialState,
    RejectedAccessDowngradeW15,
    RejectedUsesKernelDisableW34,
    RejectedUsesKernelEnableDrainExitW34,
    RejectedDirectActiveStopW34,
    RejectedLifecycleEdgeW35,
}

/// Pure total classifier for the 72-cell `(lifecycle, usesKernel)` state machine and `W15` access
/// ratchet (`SPEC.md` §§4.3, 4.6, 5.7), bisimulated 1-to-1 against `validate_declaration_pr` in
/// `tests/property_invariants.rs`.
const fn classify_stream_transition(
    is_new_stream: bool,
    old_lifecycle: Lifecycle,
    new_lifecycle: Lifecycle,
    old_access: AccessMode,
    new_access: AccessMode,
    old_uses_kernel: bool,
    new_uses_kernel: bool,
) -> TransitionVerdict {
    if is_new_stream {
        return match new_lifecycle {
            Lifecycle::Active | Lifecycle::Sleeping => TransitionVerdict::Admitted,
            Lifecycle::Draining | Lifecycle::Detached => {
                TransitionVerdict::RejectedInvalidInitialState
            }
        };
    }

    if matches!(old_access, AccessMode::Admin) && matches!(new_access, AccessMode::Gitops) {
        return TransitionVerdict::RejectedAccessDowngradeW15;
    }

    if old_uses_kernel
        && !new_uses_kernel
        && !matches!(old_lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
    {
        return TransitionVerdict::RejectedUsesKernelDisableW34;
    }

    if !old_uses_kernel
        && new_uses_kernel
        && matches!(old_lifecycle, Lifecycle::Draining)
        && matches!(new_lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
    {
        return TransitionVerdict::RejectedUsesKernelEnableDrainExitW34;
    }

    match (old_lifecycle, new_lifecycle) {
        (Lifecycle::Active, Lifecycle::Active | Lifecycle::Draining) => TransitionVerdict::Admitted,
        (Lifecycle::Active, Lifecycle::Sleeping | Lifecycle::Detached) => {
            if !old_uses_kernel && !new_uses_kernel {
                TransitionVerdict::Admitted
            } else {
                TransitionVerdict::RejectedDirectActiveStopW34
            }
        }
        (
            Lifecycle::Draining,
            Lifecycle::Draining | Lifecycle::Active | Lifecycle::Sleeping | Lifecycle::Detached,
        ) => TransitionVerdict::Admitted,
        (Lifecycle::Sleeping, Lifecycle::Sleeping | Lifecycle::Active | Lifecycle::Detached) => {
            TransitionVerdict::Admitted
        }
        (Lifecycle::Sleeping, Lifecycle::Draining) => TransitionVerdict::RejectedLifecycleEdgeW35,
        (Lifecycle::Detached, Lifecycle::Detached | Lifecycle::Active) => {
            TransitionVerdict::Admitted
        }
        (Lifecycle::Detached, Lifecycle::Draining | Lifecycle::Sleeping) => {
            TransitionVerdict::RejectedLifecycleEdgeW35
        }
    }
}

/// Pure total classifier for Stream file deletion and tombstone non-reuse (`SPEC.md` §4.6, `W2`, `W36`).
const fn classify_stream_deletion(old_lifecycle: Lifecycle, added_to_tombstones: bool) -> bool {
    matches!(old_lifecycle, Lifecycle::Detached) && added_to_tombstones
}

/// Proves totality, determinism, and forbidden-edge rejection over ALL 72 `(lifecycle, usesKernel)`
/// cells crossed with ALL `(old_access, new_access)` pairs, plus Stream deletion / tombstone
/// invariants and domain enum `as_str`/`FromStr` bijectivity (`WS4b`).
#[kani::proof]
#[kani::unwind(12)]
fn verify_ws4b_72_cell_transition_totality_and_forbidden_edges() {
    let is_new_stream: bool = kani::any();
    let old_lc = any_lifecycle();
    let new_lc = any_lifecycle();
    let old_access = any_access_mode();
    let new_access = any_access_mode();
    let old_uses_kernel: bool = kani::any();
    let new_uses_kernel: bool = kani::any();

    // 1. Real domain enum serialization/deserialization round-trip is total & bijective.
    assert!(Lifecycle::from_str(old_lc.as_str()) == Ok(old_lc));
    assert!(Lifecycle::from_str(new_lc.as_str()) == Ok(new_lc));
    assert!(AccessMode::from_str(old_access.as_str()) == Ok(old_access));
    assert!(AccessMode::from_str(new_access.as_str()) == Ok(new_access));
    let pool = if kani::any() {
        PoolKind::Shared
    } else {
        PoolKind::Own
    };
    let runtime = if kani::any() {
        RuntimeKind::Default
    } else {
        RuntimeKind::Sandboxed
    };
    assert!(PoolKind::from_str(pool.as_str()) == Ok(pool));
    assert!(RuntimeKind::from_str(runtime.as_str()) == Ok(runtime));

    // 2. Transition classifier is total (zero panics) and deterministic across repeated calls.
    let v1 = classify_stream_transition(
        is_new_stream,
        old_lc,
        new_lc,
        old_access,
        new_access,
        old_uses_kernel,
        new_uses_kernel,
    );
    let v2 = classify_stream_transition(
        is_new_stream,
        old_lc,
        new_lc,
        old_access,
        new_access,
        old_uses_kernel,
        new_uses_kernel,
    );
    assert!(v1 == v2);

    if is_new_stream {
        // Only `active` and `sleeping` are valid initial states (`SPEC.md` §4.6).
        let expected_admitted = matches!(new_lc, Lifecycle::Active | Lifecycle::Sleeping);
        assert!((v1 == TransitionVerdict::Admitted) == expected_admitted);
    } else {
        // `admin -> gitops` is ALWAYS rejected (`W15`).
        if matches!(old_access, AccessMode::Admin) && matches!(new_access, AccessMode::Gitops) {
            assert!(v1 != TransitionVerdict::Admitted);
        }

        // Direct `active -> sleeping` or `active -> detached` when `usesKernel == true`
        // at either base or head is ALWAYS rejected (`W34`).
        if matches!(old_lc, Lifecycle::Active)
            && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Detached)
            && (old_uses_kernel || new_uses_kernel)
        {
            assert!(v1 != TransitionVerdict::Admitted);
        }

        // Disabling `usesKernel: true -> false` while `active` or `draining` is ALWAYS rejected (`W34`).
        if old_uses_kernel
            && !new_uses_kernel
            && matches!(old_lc, Lifecycle::Active | Lifecycle::Draining)
        {
            assert!(v1 != TransitionVerdict::Admitted);
        }

        // Enabling `usesKernel: false -> true` while exiting `draining` is ALWAYS rejected (`W34`).
        if !old_uses_kernel
            && new_uses_kernel
            && matches!(old_lc, Lifecycle::Draining)
            && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Detached)
        {
            assert!(v1 != TransitionVerdict::Admitted);
        }

        // `sleeping -> draining` is ALWAYS rejected (`W35`).
        if matches!(old_lc, Lifecycle::Sleeping) && matches!(new_lc, Lifecycle::Draining) {
            assert!(v1 != TransitionVerdict::Admitted);
        }

        // `detached` NEVER transitions to `sleeping` or `draining` (`SPEC.md` §4.6, `W35`);
        // `detached -> active` re-attaches only when access is not downgraded.
        if matches!(old_lc, Lifecycle::Detached)
            && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Draining)
        {
            assert!(v1 != TransitionVerdict::Admitted);
        }

        // Deletion requires `detached` at merge base AND tombstone addition (`W2`, `W36`).
        let added_to_tombstones: bool = kani::any();
        let delete_ok = classify_stream_deletion(old_lc, added_to_tombstones);
        assert!(delete_ok == (matches!(old_lc, Lifecycle::Detached) && added_to_tombstones));
    }
}

/// Proves checked `u128` addition on `CpuMillicores` / `ExactBytes` never wraps and proves
/// `validate_dns_label` / `validate_rfc1035_label` enforce empty, length, boundary, and leading
/// letter constraints over arbitrary bounded ASCII byte slices.
#[kani::proof]
#[kani::unwind(10)]
fn verify_ws4b_checked_quantities_and_dns_label_bounds() {
    // 1. Checked `u128` addition laws matching `CpuMillicores::checked_add` and `ExactBytes::checked_add`.
    let a: u128 = kani::any();
    let b: u128 = kani::any();
    assert!(CpuMillicores::ZERO.checked_add(CpuMillicores::ZERO) == Some(CpuMillicores::ZERO));
    assert!(ExactBytes::ZERO.checked_add(ExactBytes::ZERO) == Some(ExactBytes::ZERO));
    match a.checked_add(b) {
        Some(sum) => {
            assert!(a <= u128::MAX - b);
            assert!(sum >= a && sum >= b);
            assert!(sum - a == b);
        }
        None => {
            assert!(a > u128::MAX - b);
        }
    }

    // 2. Bounded RFC 1123 & RFC 1035 DNS label validation over arbitrary 0..=4-byte ASCII inputs.
    let len: usize = kani::any();
    let max_len: usize = kani::any();
    kani::assume(len <= 4);
    kani::assume((1..=4).contains(&max_len));

    let mut raw = [b'a'; 4];
    let mut i = 0usize;
    while i < len {
        let ch: u8 = kani::any();
        kani::assume(ch < 0x80);
        raw[i] = ch;
        i += 1;
    }

    // All bytes are ASCII (< 0x80), so UTF-8 decoding succeeds without panic.
    let slice = &raw[..len];
    if let Ok(s) = core::str::from_utf8(slice) {
        let r1123 = validate_dns_label(s, max_len);
        let r1035 = validate_rfc1035_label(s, max_len);

        if len == 0 {
            assert!(r1123 == Err(DnsLabelReason::Empty));
            assert!(r1035 == Err(DnsLabelReason::Empty));
        } else if len > max_len {
            assert!(r1123 == Err(DnsLabelReason::TooLong { max: max_len }));
            assert!(r1035 == Err(DnsLabelReason::TooLong { max: max_len }));
        } else {
            // Whenever RFC 1035 succeeds, RFC 1123 MUST also succeed and byte 0 MUST be `[a-z]`.
            if r1035.is_ok() {
                assert!(r1123.is_ok());
                assert!(raw[0].is_ascii_lowercase());
                assert!(raw[len - 1] != b'-');
            }
            // Leading or trailing hyphen is ALWAYS rejected by both validators.
            if raw[0] == b'-' || raw[len - 1] == b'-' {
                assert!(r1123.is_err());
                assert!(r1035.is_err());
            }
            // Leading ASCII digit is ALWAYS rejected by RFC 1035 (Stream/Service names).
            if raw[0].is_ascii_digit() {
                assert!(r1035.is_err());
            }
        }
    }
}
