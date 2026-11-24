//! Bounded Kani formal safety proofs for `workspace-model` invariants (`SPEC.md` §§4.3, 4.6, 5.7,
//! 12 `W2`/`W15`/`W34`/`W35`/`W36`/`W38`).
//!
//! Feature: WS4b
//!
//! Run each harness individually under an explicit timeout guard:
//! `timeout 300 cargo kani --manifest-path controller/Cargo.toml -p workspace-model --harness <name>`
//!
//! The pure transition and deletion classifiers below are compiled both into the Kani harnesses
//! (under `#[cfg(kani)]`) and directly into `tests/property_invariants.rs` (via `#[path]`), where
//! every cell of the 272-cell `(lifecycle, usesKernel, access)` space and 16-cell deletion space
//! is bisimulated against production `validate_declaration_pr`.

use crate::domain::{AccessMode, Lifecycle};

/// Deterministic `WS4b` transition classification outcome (`SPEC.md` §§4.3, 4.6, 5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionVerdict {
    Admitted,
    RejectedInvalidInitialStateW35,
    RejectedAccessDowngradeW15,
    RejectedUsesKernelDisableW34,
    RejectedUsesKernelEnableDrainExitW34,
    RejectedDirectActiveStopW34,
    RejectedLifecycleEdgeW35,
}

/// Pure total classifier for the 72-cell `(lifecycle, usesKernel)` state machine and `W15` access
/// ratchet (`SPEC.md` §§4.3, 4.6, 5.7).
///
/// Verified symbolically over all enum combinations by Kani and bisimulated cell-by-cell against
/// production `validate_declaration_pr` in `tests/property_invariants.rs`.
#[must_use]
pub const fn classify_stream_transition(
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
                TransitionVerdict::RejectedInvalidInitialStateW35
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

/// Pure total classifier for Stream file deletion (`SPEC.md` §4.6, `W2`, `W36`), bisimulated
/// against production `validate_declaration_pr` in `tests/property_invariants.rs`.
#[must_use]
pub const fn classify_stream_deletion(old_lifecycle: Lifecycle, added_to_tombstones: bool) -> bool {
    matches!(old_lifecycle, Lifecycle::Detached) && added_to_tombstones
}

#[cfg(kani)]
mod proofs {
    use core::str::FromStr;

    use crate::domain::{
        AccessMode, Lifecycle, PoolKind, RuntimeKind, validate_dns_label, validate_rfc1035_label,
    };
    use crate::error::DnsLabelReason;

    use super::{TransitionVerdict, classify_stream_deletion, classify_stream_transition};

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

    /// Proves totality, determinism, and forbidden-edge rejection over ALL 72 `(lifecycle,
    /// usesKernel)` cells crossed with ALL `(old_access, new_access)` pairs, plus production enum
    /// `as_str`/`FromStr` bijectivity (`WS4b`).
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

        // 1. Production domain enum `as_str`/`FromStr` round-trip is total & bijective.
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

        // 2. Shared transition classifier is total and deterministic.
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
            let expected_admitted = matches!(new_lc, Lifecycle::Active | Lifecycle::Sleeping);
            assert!((v1 == TransitionVerdict::Admitted) == expected_admitted);
        } else {
            // `admin -> gitops` is ALWAYS rejected (`W15`).
            if matches!(old_access, AccessMode::Admin) && matches!(new_access, AccessMode::Gitops) {
                assert!(v1 != TransitionVerdict::Admitted);
            }

            // Direct `active -> sleeping` or `active -> detached` when `usesKernel == true` at
            // either base or head is ALWAYS rejected (`W34`).
            if matches!(old_lc, Lifecycle::Active)
                && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Detached)
                && (old_uses_kernel || new_uses_kernel)
            {
                assert!(v1 != TransitionVerdict::Admitted);
            }

            // Disabling `usesKernel: true -> false` while `active` or `draining` is rejected (`W34`).
            if old_uses_kernel
                && !new_uses_kernel
                && matches!(old_lc, Lifecycle::Active | Lifecycle::Draining)
            {
                assert!(v1 != TransitionVerdict::Admitted);
            }

            // Enabling `usesKernel: false -> true` while exiting `draining` is rejected (`W34`).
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
            // `detached -> active` re-attaches when access is not downgraded.
            if matches!(old_lc, Lifecycle::Detached)
                && matches!(new_lc, Lifecycle::Draining | Lifecycle::Sleeping)
            {
                assert!(v1 != TransitionVerdict::Admitted);
            }

            // Deletion requires `detached` at merge base AND tombstone addition (`W2`, `W36`).
            let added_to_tombstones: bool = kani::any();
            let delete_ok = classify_stream_deletion(old_lc, added_to_tombstones);
            if !matches!(old_lc, Lifecycle::Detached) || !added_to_tombstones {
                assert!(!delete_ok);
            }
        }
    }

    /// Proves exact `Result<(), DnsLabelReason>` equivalence (both positive acceptance and exact
    /// error variant precedence) directly on production `validate_dns_label` and
    /// `validate_rfc1035_label` over ALL 0..=4-byte ASCII inputs (`ch < 0x80`), plus explicit
    /// representative multi-byte UTF-8 non-ASCII cases (`WS4b`).
    #[kani::proof]
    #[kani::unwind(10)]
    fn verify_ws4b_dns_label_validators_exact_spec() {
        let len: usize = kani::any();
        let max_len: usize = kani::any();
        kani::assume(len <= 4);
        kani::assume((1..=4).contains(&max_len));

        let mut raw = [b'a'; 4];
        let mut i = 0usize;
        let mut all_allowed_chars = true;
        while i < len {
            let ch: u8 = kani::any();
            kani::assume(ch < 0x80);
            raw[i] = ch;
            if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-') {
                all_allowed_chars = false;
            }
            i += 1;
        }

        if let Ok(s) = core::str::from_utf8(&raw[..len]) {
            let r1123 = validate_dns_label(s, max_len);
            let r1035 = validate_rfc1035_label(s, max_len);

            let expected_1123 = if len == 0 {
                Err(DnsLabelReason::Empty)
            } else if len > max_len {
                Err(DnsLabelReason::TooLong { max: max_len })
            } else if !all_allowed_chars {
                Err(DnsLabelReason::InvalidCharacter)
            } else if raw[0] == b'-' || raw[len - 1] == b'-' {
                Err(DnsLabelReason::InvalidBoundary)
            } else {
                Ok(())
            };
            let expected_1035 = match expected_1123 {
                Err(reason) => Err(reason),
                Ok(()) if raw[0].is_ascii_lowercase() => Ok(()),
                Ok(()) => Err(DnsLabelReason::InvalidLeadingLetter),
            };

            assert!(r1123 == expected_1123);
            assert!(r1035 == expected_1035);
        }

        // Representative multi-byte UTF-8 non-ASCII strings (all <= 4 bytes) fail with InvalidCharacter.
        let non_ascii_idx: u8 = kani::any();
        kani::assume(non_ascii_idx < 3);
        let non_ascii = match non_ascii_idx {
            0 => "ä",
            1 => "aä",
            _ => "éa",
        };
        assert!(validate_dns_label(non_ascii, 4) == Err(DnsLabelReason::InvalidCharacter));
        assert!(validate_rfc1035_label(non_ascii, 4) == Err(DnsLabelReason::InvalidCharacter));
    }
}
