//! Feature: WS6
//!
//! Integration tests for WS6 identity service adapter and virtual SA JWKS reconciliation.
//!
//! Exercises a loopback mock of the Keycloak 26.8.2 Admin REST API and its RFC 7523
//! `federated-jwt` token endpoint (behaviour measured by `make verify-identity-live`, the ignored
//! `keycloak_live_*` test at the end of this file) with cryptographic 2048-bit RS256
//! (SHA-256 + RSA PKCS#1 v1.5) JWT verification, proving:
//! 1. Controller authenticates via RFC 7523 projected SA JWT (zero `client_secret`) and Stream A's
//!    virtual SA JWT is accepted for Stream A's client, again within its 600 s age (rejecting a
//!    wrong or second `aud`, another subject, an expired assertion and one older than 600 s).
//! 2. Cross-Stream isolation (`W16`): Stream A's JWT is refused when asserting as Stream B's client.
//! 3. Planted global-issuer fault is caught by the cross-Stream isolation check.
//! 4. Key rotation updates static JWKS (dual-key overlap -> old key retired) and unchanged JWKS is
//!    an idempotent no-op with zero admin writes (although Keycloak returns a generated `secret`
//!    on every confidential-client GET).
//! 5. Lifecycle transitions: `sleeping` preserves registration, `detached` deletes it (refusing
//!    subsequent assertions), and moved/newly-awake Streams register immediately on wake.
//! 6. Private-key guard (Invariant 3): every forbidden field (`d`, `p`, `q`, `dp`, `dq`, `qi`,
//!    `k`, `oth`, `kty: "oct"`) is rejected fail-closed BEFORE any call to `identity.adminUrl`.
//! 7. Ownership guards & cross-installation realm isolation: unmanaged pre-existing clients and
//!    foreign-installation clients sharing a realm are refused on both upsert and delete.
//! 8. Disjoint vocabularies (`W7`), projected SA token rotation + `401` auto-refresh, and zero
//!    secret/JWT leakage in structured JSON logs.
//! 9. Bounded retry backoff for waking Streams (`Unavailable` retried, `Invalid` not retried),
//!    event-driven triggers, periodic resync, leadership loss preemption, and graceful `SIGTERM`
//!    shutdown in `serve.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test harness helpers and assertions"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::identity::keycloak::{ADMIN_API_SCOPE, STREAM_WORKLOAD_SUBJECT};
use workspace_controller::identity::{
    ATTR_ACCESS_TOKEN_LIFESPAN, ATTR_PKCE_CODE_CHALLENGE_METHOD,
    ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT,
    ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED, ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED,
    ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS, ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN,
    ATTR_USE_REFRESH_TOKENS, ATTR_WORKSPACE_CLIENT_ROLE, ATTR_X509_ALLOW_REGEX,
    ATTR_X509_SUBJECTDN, CANONICAL_REALM_GROUP_SCHEME, CHANNEL_FIRST_PARTY, CHANNEL_MCP,
    CHANNEL_MCP_CLOUD, CHANNEL_MCP_MANAGED, CHANNEL_MCP_PUBLIC, CLIENT_AUTH_X509,
    CLIENT_ROLE_APP_LOGIN, CLIENT_ROLE_HOST_SERVICE_EXCHANGE, CLIENT_ROLE_HUMAN_LOGIN,
    CLIENT_ROLE_KERNEL_EXCHANGE, CLIENT_ROLE_MCP_CLOUD, CLIENT_ROLE_MCP_KERNEL_EXCHANGE,
    CLIENT_ROLE_MCP_MANAGED, CLIENT_ROLE_MCP_PUBLIC, DEFAULT_GROUP_CLAIM,
    DEFAULT_HOSTED_MODEL_CLEARANCE, DEFAULT_LOGIN_REDIRECT_URIS, DEFAULT_LOWEST_DATA_CLASS,
    DecodedJwtClaims, HostServiceAudienceRule, IdentityAdapter, IdentityError,
    IdentityLeaderWorker, IdentityReconciler, IdentityReconcilerConfig, IdentityRuntimeConfig,
    IdentityTrigger, KERNEL_EXCHANGE_ACCESS_TOKEN_LIFESPAN_SECS, KeycloakAdapterConfig,
    KeycloakIdentityAdapter, LOGIN_ACCESS_TOKEN_LIFESPAN_SECS, LOGIN_DEFAULT_CLIENT_SCOPE,
    LOGIN_PKCE_METHOD, MAPPER_APP_CHANNEL, MAPPER_APP_GROUPS,
    MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX, MAPPER_APP_HUMAN,
    MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE, MAPPER_APP_PREFERRED_USERNAME,
    MAPPER_HOST_SERVICE_AUDIENCE, MAPPER_HOST_SERVICE_HUMAN, MAPPER_HOST_SERVICE_ROLES,
    MAPPER_KERNEL_AUDIENCE, MAPPER_KERNEL_CHANNEL, MAPPER_KERNEL_HUMAN, MAPPER_KERNEL_ROLES,
    MAPPER_MCP_APPLICATION_ROLES, MAPPER_MCP_CHANNEL, MAPPER_MCP_DESTINATION_CLEARANCE,
    MAPPER_MCP_HUMAN, MAPPER_MCP_KERNEL_AUDIENCE, MAPPER_MCP_KERNEL_CHANNEL,
    MAPPER_MCP_KERNEL_EXCHANGE_AUDIENCE, MAPPER_MCP_KERNEL_HUMAN, MAPPER_MCP_KERNEL_ROLES,
    MAPPER_MCP_RESOURCE_AUDIENCE, MAPPER_MCP_TRUST_TIER, MAPPER_STREAM_AUDIENCE,
    MAPPER_STREAM_GROUPS, MAPPER_STREAM_HUMAN, MCP_LOOPBACK_REDIRECT_URI, MCP_SCOPE_DRAFT,
    MCP_SCOPE_READ, MCP_SCOPE_UPLOAD, McpOperation, PublicJwks, RFC7523_JWT_BEARER_ASSERTION_TYPE,
    RFC8693_ACCESS_TOKEN_TYPE, RFC8693_TOKEN_EXCHANGE_GRANT_TYPE, ReconcileAction,
    STREAM_KERNEL_EXCHANGE_SUBJECT, STREAM_MCP_EXCHANGE_SUBJECT, StreamClientIdTemplate,
    StreamIdentitySource, StreamIdentityTarget, StreamMcpRegistration, StreamSaIssuer,
    TRUST_TIER_CLOUD_CONNECTOR, TRUST_TIER_MANAGED_MTLS, TRUST_TIER_PUBLIC_LOOPBACK, UpsertOutcome,
    VirtualClusterTlsPolicy, VirtualJwksFetcher, check_first_party_channel_write,
    check_managed_presenter_binding, check_mcp_admission, check_mcp_operation_scope,
    fetch_jwks_from_kubeconfig_yaml, seed_access, send_access_changes,
};
use workspace_controller::leader::{LeaseStore, LeaseStoreError};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::serve::run_serve_with_worker;
use workspace_model::config::{ControllerConfig, LogLevel};
use workspace_model::declarations::{McpCloudConnectorSpec, McpManagedClientSpec};
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::error::{ErrorClass, Redacted};

// ============================================================================
// Pure-Rust SHA-256 + 2048-bit RSA PKCS#1 v1.5 (RS256) JWT test crypto (CRT)
// ============================================================================

const RSA_PUBLIC_EXPONENT: u32 = 65_537;

/// Synthetic test prime offsets `(k1, k2)` where `p = 3*2^1022 + k1` and `q = 3*2^1022 + k2`
/// are 1024-bit primes with `gcd(65537, (p-1)(q-1)) == 1`, producing exact 2048-bit RSA moduli
/// computed arithmetically at runtime (zero static PEM private keys in repository).
const KEY_PAIR_CONTROLLER: (u64, u64) = (1037, 1697);
const KEY_PAIR_STREAM_A_V1: (u64, u64) = (1937, 2087);
const KEY_PAIR_STREAM_A_V2: (u64, u64) = (2197, 3031);
const KEY_PAIR_STREAM_B_V1: (u64, u64) = (3727, 5111);

/// Minimal unsigned big integer in little-endian base 2^32 limbs for test-only 2048-bit RS256.
#[derive(Clone, PartialEq, Eq, Debug)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else if v <= u64::from(u32::MAX) {
            Self {
                limbs: vec![v as u32],
            }
        } else {
            Self {
                limbs: vec![v as u32, (v >> 32) as u32],
            }
        }
    }

    /// Computes `3 * 2^1022 + offset` (exact 1024-bit integer so product of two is 2048 bits).
    fn prime_1024(offset: u64) -> Self {
        let two_1022 = Self::one().shl_bits(1022);
        let three_times = two_1022.add(&two_1022).add(&two_1022);
        three_times.add(&Self::from_u64(offset))
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut res = Self::zero();
        for &b in bytes {
            res = res.shl_bits(8).add(&Self::from_u64(u64::from(b)));
        }
        res
    }

    fn to_be_bytes_padded(&self, width: usize) -> Vec<u8> {
        let mut raw = Vec::new();
        for &limb in &self.limbs {
            raw.extend_from_slice(&limb.to_le_bytes());
        }
        while raw.last() == Some(&0) {
            raw.pop();
        }
        raw.reverse();
        if raw.len() >= width {
            raw
        } else {
            let mut out = vec![0_u8; width - raw.len()];
            out.extend_from_slice(&raw);
            out
        }
    }

    fn to_be_bytes_minimal(&self) -> Vec<u8> {
        let mut raw = Vec::new();
        for &limb in &self.limbs {
            raw.extend_from_slice(&limb.to_le_bytes());
        }
        while raw.last() == Some(&0) {
            raw.pop();
        }
        raw.reverse();
        if raw.is_empty() { vec![0] } else { raw }
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn get_bit(&self, bit: usize) -> bool {
        let limb_idx = bit / 32;
        let bit_idx = bit % 32;
        self.limbs
            .get(limb_idx)
            .is_some_and(|&limb| ((limb >> bit_idx) & 1) != 0)
    }

    fn set_bit(&mut self, bit: usize) {
        let limb_idx = bit / 32;
        let bit_idx = bit % 32;
        if self.limbs.len() <= limb_idx {
            self.limbs.resize(limb_idx + 1, 0);
        }
        self.limbs[limb_idx] |= 1_u32 << bit_idx;
    }

    fn shl_bits(&self, shift: usize) -> Self {
        if self.is_zero() || shift == 0 {
            return self.clone();
        }
        let word_shift = shift / 32;
        let bit_shift = shift % 32;
        let mut limbs = vec![0_u32; self.limbs.len() + word_shift + 1];
        for (i, &limb) in self.limbs.iter().enumerate() {
            let val = u64::from(limb) << bit_shift;
            limbs[i + word_shift] |= val as u32;
            limbs[i + word_shift + 1] |= (val >> 32) as u32;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                let ord = a.cmp(b);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            std::cmp::Ordering::Equal
        })
    }

    fn add(&self, other: &Self) -> Self {
        let max_len = self.limbs.len().max(other.limbs.len());
        let mut limbs = Vec::with_capacity(max_len + 1);
        let mut carry = 0_u64;
        for i in 0..max_len {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let sum = a + b + carry;
            limbs.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            limbs.push(carry as u32);
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn sub(&self, other: &Self) -> Self {
        assert!(self.cmp_val(other) != std::cmp::Ordering::Less);
        let mut limbs = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0_i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1_i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            limbs.push(diff as u32);
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut limbs = vec![0_u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0_u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u64::from(a) * u64::from(b) + u64::from(limbs[i + j]) + carry;
                limbs[i + j] = prod as u32;
                carry = prod >> 32;
            }
            limbs[i + other.limbs.len()] = carry as u32;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        assert!(!divisor.is_zero());
        if self.cmp_val(divisor) == std::cmp::Ordering::Less {
            return (Self::zero(), self.clone());
        }
        let mut quotient = Self::zero();
        let mut remainder = Self::zero();
        for bit in (0..self.bit_len()).rev() {
            remainder = remainder.shl_bits(1);
            if self.get_bit(bit) {
                remainder.set_bit(0);
            }
            if remainder.cmp_val(divisor) != std::cmp::Ordering::Less {
                remainder = remainder.sub(divisor);
                quotient.set_bit(bit);
            }
        }
        quotient.trim();
        remainder.trim();
        (quotient, remainder)
    }

    fn rem(&self, modulus: &Self) -> Self {
        self.div_rem(modulus).1
    }

    fn mod_pow(&self, exp: &Self, modulus: &Self) -> Self {
        let mut result = Self::one().rem(modulus);
        let mut base = self.rem(modulus);
        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                result = result.mul(&base).rem(modulus);
            }
            base = base.mul(&base).rem(modulus);
        }
        result
    }

    fn mod_inv(&self, modulus: &Self) -> Self {
        let mut r0 = modulus.clone();
        let mut r1 = self.rem(modulus);
        let mut t0 = (Self::zero(), false);
        let mut t1 = (Self::one(), false);

        while !r1.is_zero() {
            let (q, r2) = r0.div_rem(&r1);
            let q_t1 = q.mul(&t1.0);
            let t2 = signed_sub(&t0, &(q_t1, t1.1));
            r0 = r1;
            r1 = r2;
            t0 = t1;
            t1 = t2;
        }
        assert_eq!(r0, Self::one(), "modulus and exponent must be coprime");
        if t0.1 {
            let rem = t0.0.rem(modulus);
            if rem.is_zero() {
                Self::zero()
            } else {
                modulus.sub(&rem)
            }
        } else {
            t0.0.rem(modulus)
        }
    }
}

fn signed_sub(a: &(BigUint, bool), b: &(BigUint, bool)) -> (BigUint, bool) {
    let neg_b = (b.0.clone(), !b.1);
    if a.1 == neg_b.1 {
        (a.0.add(&neg_b.0), a.1)
    } else {
        match a.0.cmp_val(&neg_b.0) {
            std::cmp::Ordering::Greater => (a.0.sub(&neg_b.0), a.1),
            std::cmp::Ordering::Less => (neg_b.0.sub(&a.0), neg_b.1),
            std::cmp::Ordering::Equal => (BigUint::zero(), false),
        }
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0_u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(
            TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                TABLE[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))],
            ));
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[usize::from(b2 & 0x3F)]));
        }
    }
    out
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() || input.len() % 4 == 1 {
        return Err("invalid base64url length");
    }
    let vals: Result<Vec<u8>, &'static str> = input
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err("invalid base64url character"),
        })
        .collect();
    let vals = vals?;
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() >= 3 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() == 4 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Ok(out)
}

/// DigestInfo ASN.1 DER prefix for SHA-256 per RFC 8017 §9.2.
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

fn emsa_pkcs1_v15_sha256(msg: &[u8], k_bytes: usize) -> Vec<u8> {
    let digest = sha256(msg);
    let t_len = SHA256_DIGEST_INFO_PREFIX.len() + digest.len();
    assert!(k_bytes >= t_len + 11);
    let ps_len = k_bytes - t_len - 3;
    let mut em = Vec::with_capacity(k_bytes);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xff);
    em.push(0x00);
    em.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
    em.extend_from_slice(&digest);
    em
}

#[derive(Clone)]
struct TestRsaKeypair {
    kid: String,
    n: BigUint,
    e: BigUint,
    p: BigUint,
    q: BigUint,
    dp: BigUint,
    dq: BigUint,
    qinv: BigUint,
    modulus_bytes: usize,
}

impl TestRsaKeypair {
    fn from_prime_offsets(kid: impl Into<String>, (k1, k2): (u64, u64)) -> Self {
        let p = BigUint::prime_1024(k1);
        let q = BigUint::prime_1024(k2);
        let n = p.mul(&q);
        let e = BigUint::from_u64(u64::from(RSA_PUBLIC_EXPONENT));
        let p1 = p.sub(&BigUint::one());
        let q1 = q.sub(&BigUint::one());
        let dp = e.mod_inv(&p1);
        let dq = e.mod_inv(&q1);
        let qinv = q.mod_inv(&p);
        let modulus_bytes = n.bit_len().div_ceil(8);
        assert_eq!(n.bit_len(), 2048);
        Self {
            kid: kid.into(),
            n,
            e,
            p,
            q,
            dp,
            dq,
            qinv,
            modulus_bytes,
        }
    }

    fn public_jwk_value(&self) -> Value {
        json!({
            "use": "sig",
            "kty": "RSA",
            "kid": self.kid,
            "alg": "RS256",
            "n": b64url_encode(&self.n.to_be_bytes_minimal()),
            "e": b64url_encode(&self.e.to_be_bytes_minimal()),
        })
    }

    fn sign_rs256_bytes(&self, msg: &[u8]) -> Vec<u8> {
        let em = emsa_pkcs1_v15_sha256(msg, self.modulus_bytes);
        let m = BigUint::from_be_bytes(&em);
        // CRT RSA signing: m1 = m^dp mod p, m2 = m^dq mod q, h = qinv * (m1 - m2) mod p, s = m2 + h*q
        let m1 = m.rem(&self.p).mod_pow(&self.dp, &self.p);
        let m2 = m.rem(&self.q).mod_pow(&self.dq, &self.q);
        let m2_mod_p = m2.rem(&self.p);
        let diff = if m1.cmp_val(&m2_mod_p) != std::cmp::Ordering::Less {
            m1.sub(&m2_mod_p)
        } else {
            m1.add(&self.p).sub(&m2_mod_p)
        };
        let h = self.qinv.mul(&diff).rem(&self.p);
        let s = m2.add(&h.mul(&self.q));
        s.to_be_bytes_padded(self.modulus_bytes)
    }

    fn sign_rs256_jwt(&self, claims: &Value) -> String {
        let header = json!({
            "alg": "RS256",
            "kid": self.kid,
            "typ": "JWT",
        });
        let header_b64 = b64url_encode(serde_json::to_string(&header).unwrap().as_bytes());
        let payload_b64 = b64url_encode(serde_json::to_string(claims).unwrap().as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_b64 = b64url_encode(&self.sign_rs256_bytes(signing_input.as_bytes()));
        format!("{signing_input}.{sig_b64}")
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 0x80 {
        out.push(u8::try_from(body.len()).unwrap());
    } else if body.len() <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(body.len()).unwrap());
    } else {
        out.push(0x82);
        out.push(u8::try_from(body.len() >> 8).unwrap());
        out.push(u8::try_from(body.len() & 0xFF).unwrap());
    }
    out.extend_from_slice(body);
    out
}

fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(i) => &bytes[i..],
        None => &[0_u8],
    };
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn b64_std_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(
            TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                TABLE[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[usize::from(b2 & 0x3F)]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds a minimal RFC 5280 self-signed X.509 v3 certificate (DER) with exact `CN=<cn>` signed by
/// `key` using `sha256WithRSAEncryption` (for live Keycloak `26.8.2` `client-x509` tests).
fn build_self_signed_x509_der(key: &TestRsaKeypair, cn: &str) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let alg_sha256_rsa = der_tlv(
        0x30,
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
        ],
    );
    let mut cn_atv_body = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    cn_atv_body.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
    let name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &cn_atv_body)));
    let mut validity_body = der_tlv(0x17, concat!("240101", "000000Z").as_bytes());
    validity_body.extend_from_slice(&der_tlv(0x17, concat!("351231", "235959Z").as_bytes()));
    let validity = der_tlv(0x30, &validity_body);

    let alg_rsa = der_tlv(
        0x30,
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ],
    );
    let mut rsa_pub_body = der_uint(&key.n.to_be_bytes_minimal());
    rsa_pub_body.extend_from_slice(&der_uint(&key.e.to_be_bytes_minimal()));
    let mut spki_body = alg_rsa;
    spki_body.extend_from_slice(&der_bit_string(&der_tlv(0x30, &rsa_pub_body)));
    let spki = der_tlv(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&alg_sha256_rsa);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let sig = key.sign_rs256_bytes(&tbs);
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&alg_sha256_rsa);
    cert_body.extend_from_slice(&der_bit_string(&sig));
    der_tlv(0x30, &cert_body)
}

fn verify_rs256_against_public_jwk(
    signing_input: &str,
    sig_b64: &str,
    n_b64: &str,
    e_b64: &str,
) -> bool {
    let Ok(sig_bytes) = b64url_decode(sig_b64) else {
        return false;
    };
    let Ok(n_bytes) = b64url_decode(n_b64) else {
        return false;
    };
    let Ok(e_bytes) = b64url_decode(e_b64) else {
        return false;
    };
    let n = BigUint::from_be_bytes(&n_bytes);
    let e = BigUint::from_be_bytes(&e_bytes);
    let s = BigUint::from_be_bytes(&sig_bytes);
    if n.bit_len() < 2048 || s.cmp_val(&n) != std::cmp::Ordering::Less {
        return false;
    }
    let k_bytes = n.bit_len().div_ceil(8);
    let recovered = s.mod_pow(&e, &n).to_be_bytes_padded(k_bytes);
    let expected = emsa_pkcs1_v15_sha256(signing_input.as_bytes(), k_bytes);
    recovered == expected
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ============================================================================
// Loopback Mock of Keycloak 26.8.2: Admin REST API + RFC 7523 `federated-jwt` Token Endpoint
// ============================================================================
//
// Mirrors what `make verify-identity-live` measured against the pinned Keycloak container: a
// workload assertion selects the identity provider by its `iss`, then the client by
// (`jwt.credential.issuer` = provider alias, `jwt.credential.sub` = assertion `sub`); a `client_id`
// form parameter naming another client, a wrong or second audience, an inactive or too old
// assertion and, where the provider refuses reuse, a replayed `jti` are refused with `400`, an
// unknown issuer, subject or key with `401`. Confidential clients carry a generated `secret` on every GET.

#[derive(Debug, Clone, Default)]
struct MockKeycloakMetrics {
    token_exchanges: usize,
    workload_assertions_accepted: usize,
    workload_assertions_rejected: usize,
    admin_lookups: usize,
    admin_creates: usize,
    admin_updates: usize,
    admin_deletes: usize,
    mapper_creates: usize,
    mapper_updates: usize,
    mapper_deletes: usize,
    scope_adds: usize,
    scope_deletes: usize,
    idp_lookups: usize,
    idp_creates: usize,
    idp_updates: usize,
    idp_deletes: usize,
    group_lookups: usize,
    group_creates: usize,
    group_deletes: usize,
    group_member_adds: usize,
    group_member_removes: usize,
    deleted_group_paths: Vec<String>,
    membership_touched_group_paths: Vec<String>,
    saw_client_secret_param: bool,
    saw_secret_field_in_client_write: bool,
}

struct MockKeycloakState {
    realm: String,
    realm_issuer_url: String,
    controller_client_id: String,
    controller_public_jwks: PublicJwks,
    realm_signing_key: TestRsaKeypair,
    expected_controller_issuer: String,
    /// When `true`, injects the planted fault from Issue #17: the token endpoint takes the client
    /// from the `client_id` parameter and accepts a signature by ANY registered identity provider
    /// instead of only the provider bound to that client.
    global_issuer_fault: bool,
    /// Force next Admin API call to return `401 Unauthorized` once (tests auto-refresh).
    force_next_admin_401: bool,
    /// When `true`, omits `protocolMappers` from `GET /clients?clientId=...` list responses so
    /// tests verify the adapter falls back to `GET /clients/{id}/protocol-mappers/models`.
    omit_mappers_in_client_list: bool,
    /// When `true`, simulates Keycloak 26.8.2 FGAP v2 where `view` on `ebene2` does not cascade
    /// to child groups: `GET /groups/{id}/children` returns `200 []` while `POST` returns `409`
    /// when the child already exists.
    fgap_v2_hide_children: bool,
    /// Optional forced HTTP status returned by `POST /groups/{id}/children` (e.g. `403`, `500`).
    force_group_create_status: Option<&'static str>,
    /// Optional override payload returned for `GET /group-by-path/{path}` (tests mismatched path/name/parentId).
    override_group_by_path: Option<Value>,
    valid_admin_tokens: Vec<String>,
    next_token_seq: u64,
    next_client_uuid_seq: u64,
    next_mapper_uuid_seq: u64,
    next_scope_uuid_seq: u64,
    next_role_uuid_seq: u64,
    next_group_uuid_seq: u64,
    clients: BTreeMap<String, Map<String, Value>>,
    realm_scopes: Vec<Map<String, Value>>,
    default_realm_scopes: Vec<String>,
    client_roles: BTreeMap<String, Vec<Map<String, Value>>>,
    scope_mappings: BTreeMap<(String, String), Vec<Map<String, Value>>>,
    groups: BTreeMap<String, Map<String, Value>>,
    users: BTreeMap<String, Map<String, Value>>,
    group_members: BTreeMap<String, BTreeSet<String>>,
    idps: BTreeMap<String, Map<String, Value>>,
    used_jtis: BTreeSet<String>,
    metrics: MockKeycloakMetrics,
}

struct MockKeycloakServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockKeycloakState>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MockKeycloakServer {
    async fn start(
        realm: impl Into<String>,
        controller_client_id: impl Into<String>,
        controller_key: &TestRsaKeypair,
        expected_controller_issuer: impl Into<String>,
        global_issuer_fault: bool,
    ) -> Self {
        let realm = realm.into();
        let controller_jwks_raw =
            serde_json::to_vec(&json!({ "keys": [controller_key.public_jwk_value()] })).unwrap();
        let controller_public_jwks = PublicJwks::parse_and_validate(&controller_jwks_raw).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let realm_issuer_url = format!("http://{addr}/realms/{realm}");

        let state = Arc::new(Mutex::new(MockKeycloakState {
            realm,
            realm_issuer_url,
            controller_client_id: controller_client_id.into(),
            controller_public_jwks,
            realm_signing_key: TestRsaKeypair::from_prime_offsets(
                "mock-realm-rs256",
                KEY_PAIR_CONTROLLER,
            ),
            expected_controller_issuer: expected_controller_issuer.into(),
            global_issuer_fault,
            force_next_admin_401: false,
            omit_mappers_in_client_list: false,
            fgap_v2_hide_children: false,
            force_group_create_status: None,
            override_group_by_path: None,
            valid_admin_tokens: Vec::new(),
            next_token_seq: 1,
            next_client_uuid_seq: 1,
            next_mapper_uuid_seq: 1,
            next_scope_uuid_seq: 1,
            next_role_uuid_seq: 1,
            next_group_uuid_seq: 1,
            clients: BTreeMap::new(),
            realm_scopes: MOCK_REALM_SCOPES
                .iter()
                .map(|(id, name)| {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String((*id).to_owned()));
                    m.insert("name".to_owned(), Value::String((*name).to_owned()));
                    m.insert(
                        "protocol".to_owned(),
                        Value::String("openid-connect".to_owned()),
                    );
                    m.insert("attributes".to_owned(), Value::Object(Map::new()));
                    m.insert("protocolMappers".to_owned(), Value::Array(Vec::new()));
                    m
                })
                .collect(),
            default_realm_scopes: vec![
                "basic".to_owned(),
                "roles".to_owned(),
                "realm-kernel-scope".to_owned(),
            ],
            client_roles: BTreeMap::new(),
            scope_mappings: BTreeMap::new(),
            groups: BTreeMap::new(),
            users: BTreeMap::new(),
            group_members: BTreeMap::new(),
            idps: BTreeMap::new(),
            used_jtis: BTreeSet::new(),
            metrics: MockKeycloakMetrics::default(),
        }));

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        if let Ok((stream, _)) = accepted {
                            let st = Arc::clone(&server_state);
                            tokio::spawn(async move {
                                handle_mock_keycloak_conn(stream, st).await;
                            });
                        }
                    }
                }
            }
        });

        Self {
            addr,
            state,
            stop_tx: Some(stop_tx),
        }
    }

    fn admin_url(&self) -> String {
        let realm = self.state.lock().unwrap().realm.clone();
        format!("http://{}/admin/realms/{realm}", self.addr)
    }

    /// `identity.issuer`: the only audience Keycloak accepts on a federated client assertion.
    fn realm_issuer(&self) -> String {
        self.state.lock().unwrap().realm_issuer_url.clone()
    }

    fn token_endpoint(&self) -> String {
        format!("{}/protocol/openid-connect/token", self.realm_issuer())
    }

    fn adapter_config(
        &self,
        sa_token_path: PathBuf,
        client_id_template: StreamClientIdTemplate,
    ) -> KeycloakAdapterConfig {
        let ctrl_id = self.state.lock().unwrap().controller_client_id.clone();
        let mut cfg = KeycloakAdapterConfig::new(self.admin_url(), self.token_endpoint(), ctrl_id)
            .allow_loopback_http_for_tests();
        cfg.sa_token_path = sa_token_path;
        cfg.client_id_template = client_id_template;
        cfg.request_timeout = Duration::from_secs(4);
        cfg
    }

    fn metrics(&self) -> MockKeycloakMetrics {
        self.state.lock().unwrap().metrics.clone()
    }

    fn insert_preexisting_client(&self, uuid: &str, client_obj: Map<String, Value>) {
        self.state
            .lock()
            .unwrap()
            .clients
            .insert(uuid.to_owned(), client_obj);
    }

    fn get_client_by_client_id(&self, client_id: &str) -> Option<Map<String, Value>> {
        self.state
            .lock()
            .unwrap()
            .clients
            .values()
            .find(|c| c.get("clientId").and_then(Value::as_str) == Some(client_id))
            .cloned()
    }

    fn get_client_role_names(&self, client_id: &str) -> BTreeSet<String> {
        let st = self.state.lock().unwrap();
        let Some(uuid) = st
            .clients
            .iter()
            .find(|(_, c)| c.get("clientId").and_then(Value::as_str) == Some(client_id))
            .map(|(id, _)| id.clone())
        else {
            return BTreeSet::new();
        };
        st.client_roles
            .get(&uuid)
            .map(|roles| {
                roles
                    .iter()
                    .filter_map(|r| r.get("name").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn get_scope_mapping_role_names(
        &self,
        client_id: &str,
        target_client_id: &str,
    ) -> BTreeSet<String> {
        let st = self.state.lock().unwrap();
        let Some(src_uuid) = st
            .clients
            .iter()
            .find(|(_, c)| c.get("clientId").and_then(Value::as_str) == Some(client_id))
            .map(|(id, _)| id.clone())
        else {
            return BTreeSet::new();
        };
        let Some(target_uuid) = st
            .clients
            .iter()
            .find(|(_, c)| c.get("clientId").and_then(Value::as_str) == Some(target_client_id))
            .map(|(id, _)| id.clone())
        else {
            return BTreeSet::new();
        };
        st.scope_mappings
            .get(&(src_uuid, target_uuid))
            .map(|roles| {
                roles
                    .iter()
                    .filter_map(|r| r.get("name").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn mutate_client_by_client_id(
        &self,
        client_id: &str,
        mutator: impl FnOnce(&mut Map<String, Value>),
    ) {
        let mut st = self.state.lock().unwrap();
        let client = st
            .clients
            .values_mut()
            .find(|c| c.get("clientId").and_then(Value::as_str) == Some(client_id))
            .expect("expected client in mock state");
        mutator(client);
    }

    fn seed_realm_group(&self, full_path: &str) -> String {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.groups.get(full_path) {
            return existing["id"].as_str().unwrap().to_owned();
        }
        let parent_id = full_path
            .rsplit_once('/')
            .and_then(|(parent_path, _)| {
                (!parent_path.is_empty()).then(|| {
                    st.groups
                        .get(parent_path)
                        .and_then(|g| g.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
            })
            .flatten();
        let gid = format!("kc-group-uuid-{}", st.next_group_uuid_seq);
        st.next_group_uuid_seq += 1;
        let name = full_path.rsplit('/').next().unwrap_or(full_path).to_owned();
        let mut obj = Map::new();
        obj.insert("id".to_owned(), Value::String(gid.clone()));
        obj.insert("name".to_owned(), Value::String(name));
        obj.insert("path".to_owned(), Value::String(full_path.to_owned()));
        if let Some(pid) = parent_id {
            obj.insert("parentId".to_owned(), Value::String(pid));
        }
        st.groups.insert(full_path.to_owned(), obj);
        gid
    }

    fn seed_stream_realm_group_parent(&self, factory: &str, stream: &str) -> String {
        self.seed_realm_group(&format!("/{factory}"));
        let parent = self.seed_realm_group(&format!("/{factory}/{stream}"));
        for platform_role in ["admin", "gitops", "lead"] {
            self.seed_realm_group(&format!("/{factory}/{stream}/{platform_role}"));
        }
        parent
    }

    fn get_child_group_names(&self, factory: &str, stream: &str) -> BTreeSet<String> {
        let prefix = format!("/{factory}/{stream}/");
        let st = self.state.lock().unwrap();
        st.groups
            .keys()
            .filter_map(|path| {
                let tail = path.strip_prefix(&prefix)?;
                (!tail.contains('/') && !tail.is_empty()).then(|| tail.to_owned())
            })
            .collect()
    }

    fn set_fgap_v2_hide_children(&self, hide: bool) {
        self.state.lock().unwrap().fgap_v2_hide_children = hide;
    }

    fn seed_user(&self, id: &str, username: &str) {
        let mut obj = Map::new();
        obj.insert("id".to_owned(), Value::String(id.to_owned()));
        obj.insert("username".to_owned(), Value::String(username.to_owned()));
        self.state.lock().unwrap().users.insert(id.to_owned(), obj);
    }

    fn add_user_to_group_path(&self, full_path: &str, user_id: &str) {
        let mut st = self.state.lock().unwrap();
        let gid = st
            .groups
            .get(full_path)
            .and_then(|g| g.get("id"))
            .and_then(Value::as_str)
            .expect("group path must be seeded before adding member")
            .to_owned();
        st.group_members
            .entry(gid)
            .or_default()
            .insert(user_id.to_owned());
    }

    fn get_group_member_ids(&self, full_path: &str) -> BTreeSet<String> {
        let st = self.state.lock().unwrap();
        let Some(gid) = st
            .groups
            .get(full_path)
            .and_then(|g| g.get("id"))
            .and_then(Value::as_str)
        else {
            return BTreeSet::new();
        };
        st.group_members.get(gid).cloned().unwrap_or_default()
    }

    fn has_group_path(&self, full_path: &str) -> bool {
        self.state.lock().unwrap().groups.contains_key(full_path)
    }

    fn insert_legacy_client_role(&self, client_id: &str, role_name: &str) -> Map<String, Value> {
        let mut st = self.state.lock().unwrap();
        let uuid = st
            .clients
            .iter()
            .find(|(_, c)| c.get("clientId").and_then(Value::as_str) == Some(client_id))
            .map(|(id, _)| id.clone())
            .expect("expected client in mock state");
        let rid = format!("kc-legacy-role-{}", st.next_role_uuid_seq);
        st.next_role_uuid_seq += 1;
        let mut role = Map::new();
        role.insert("id".to_owned(), Value::String(rid));
        role.insert("name".to_owned(), Value::String(role_name.to_owned()));
        role.insert("clientRole".to_owned(), Value::Bool(true));
        role.insert("containerId".to_owned(), Value::String(uuid.clone()));
        st.client_roles.entry(uuid).or_default().push(role.clone());
        role
    }

    fn insert_legacy_scope_mapping(
        &self,
        src_client_id: &str,
        target_client_id: &str,
        role: Map<String, Value>,
    ) {
        let mut st = self.state.lock().unwrap();
        let src_uuid = st
            .clients
            .iter()
            .find(|(_, c)| c.get("clientId").and_then(Value::as_str) == Some(src_client_id))
            .map(|(id, _)| id.clone())
            .expect("expected source client in mock state");
        let target_uuid = st
            .clients
            .iter()
            .find(|(_, c)| c.get("clientId").and_then(Value::as_str) == Some(target_client_id))
            .map(|(id, _)| id.clone())
            .expect("expected target client in mock state");
        st.scope_mappings
            .entry((src_uuid, target_uuid))
            .or_default()
            .push(role);
    }

    async fn present_workload_assertion(&self, client_id: &str, jwt: &str) -> (u16, String) {
        let token_path = {
            let realm = self.state.lock().unwrap().realm.clone();
            format!("/realms/{realm}/protocol/openid-connect/token")
        };
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_assertion_type={}&client_assertion={}",
            url_encode(client_id),
            url_encode(RFC7523_JWT_BEARER_ASSERTION_TYPE),
            url_encode(jwt),
        );
        raw_http_post(
            self.addr,
            &token_path,
            "application/x-www-form-urlencoded",
            &body,
        )
        .await
    }

    fn mint_realm_human_token(
        &self,
        sub: &str,
        azp: &str,
        aud: &[&str],
        groups: &[&str],
        ttl_secs: u64,
    ) -> String {
        let st = self.state.lock().unwrap();
        let now = unix_now_secs();
        let aud_val = if aud.len() == 1 {
            Value::String(aud[0].to_owned())
        } else {
            Value::Array(aud.iter().map(|a| Value::String((*a).to_owned())).collect())
        };
        st.realm_signing_key.sign_rs256_jwt(&json!({
            "iss": st.realm_issuer_url,
            "sub": sub,
            "azp": azp,
            "aud": aud_val,
            "groups": groups,
            "iat": now,
            "nbf": now,
            "exp": now + ttl_secs,
        }))
    }

    fn verify_realm_token(&self, token: &str) -> Value {
        let st = self.state.lock().unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "expected compact 3-part JWT");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let jwk = st.realm_signing_key.public_jwk_value();
        assert!(
            verify_rs256_against_public_jwk(
                &signing_input,
                parts[2],
                jwk["n"].as_str().unwrap(),
                jwk["e"].as_str().unwrap(),
            ),
            "exchanged token RS256 signature must verify against realm public key"
        );
        decode_jwt_part(token, 1).unwrap()
    }

    async fn present_token_exchange(
        &self,
        client_id: &str,
        client_assertion: &str,
        subject_token: &str,
        audience: Option<&str>,
        requested_token_type: Option<&str>,
    ) -> (u16, String) {
        let token_path = {
            let realm = self.state.lock().unwrap().realm.clone();
            format!("/realms/{realm}/protocol/openid-connect/token")
        };
        let mut body = format!(
            "grant_type={}&client_id={}&client_assertion_type={}&client_assertion={}&subject_token={}&subject_token_type={}",
            url_encode(RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
            url_encode(client_id),
            url_encode(RFC7523_JWT_BEARER_ASSERTION_TYPE),
            url_encode(client_assertion),
            url_encode(subject_token),
            url_encode(RFC8693_ACCESS_TOKEN_TYPE),
        );
        if let Some(aud) = audience {
            body.push_str("&audience=");
            body.push_str(&url_encode(aud));
        }
        if let Some(rtt) = requested_token_type {
            body.push_str("&requested_token_type=");
            body.push_str(&url_encode(rtt));
        }
        raw_http_post(
            self.addr,
            &token_path,
            "application/x-www-form-urlencoded",
            &body,
        )
        .await
    }
}

impl Drop for MockKeycloakServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_mock_keycloak_conn(mut stream: TcpStream, state: Arc<Mutex<MockKeycloakState>>) {
    loop {
        let Some((method, target, headers, body)) = read_http_request(&mut stream).await else {
            return;
        };
        let wants_close = headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let conn_hdr = if wants_close { "close" } else { "keep-alive" };
        let (status_line, resp_body) =
            route_mock_keycloak(&state, &method, &target, &headers, &body);
        let resp = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{resp_body}",
            resp_body.len()
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        if wants_close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 262_144 {
            return None;
        }
    }

    let head_str = core::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..buf.len().min(header_end + content_length)].to_vec();
    Some((method, target, headers, body))
}

/// Keycloak's answer when no identity provider, client or key matches (`401`).
fn invalid_client_credentials() -> (&'static str, String) {
    (
        "401 Unauthorized",
        json!({"error": "invalid_client", "error_description": "Invalid client or Invalid client credentials"})
            .to_string(),
    )
}

/// Keycloak's answer when the validator refuses a found client's assertion (`400`).
fn invalid_client(description: &str) -> (&'static str, String) {
    (
        "400 Bad Request",
        json!({"error": "invalid_client", "error_description": description}).to_string(),
    )
}

fn idp_config_str<'a>(idp: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    idp.get("config")
        .and_then(Value::as_object)
        .and_then(|c| c.get(key))
        .and_then(Value::as_str)
}

fn route_mock_keycloak(
    state: &Arc<Mutex<MockKeycloakState>>,
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> (&'static str, String) {
    let mut st = state.lock().unwrap();
    let token_path = format!("/realms/{}/protocol/openid-connect/token", st.realm);
    let admin_prefix = format!("/admin/realms/{}/", st.realm);
    let clients_prefix = format!("/admin/realms/{}/clients", st.realm);
    let client_scopes_path = format!("/admin/realms/{}/client-scopes", st.realm);
    let idps_prefix = format!("/admin/realms/{}/identity-provider/instances", st.realm);
    let expected_aud = st.realm_issuer_url.clone();

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    // 1. RFC 7523 Token Endpoint
    if method == "POST" && path == token_path {
        let form = parse_form_urlencoded(core::str::from_utf8(body).unwrap_or(""));
        if form.contains_key("client_secret") {
            // Keycloak refuses the generated secret of a `federated-jwt` client.
            st.metrics.saw_client_secret_param = true;
            return invalid_client_credentials();
        }
        let grant_type = form.get("grant_type").map(String::as_str);
        if !matches!(
            grant_type,
            Some("client_credentials") | Some(RFC8693_TOKEN_EXCHANGE_GRANT_TYPE)
        ) || form.get("client_assertion_type").map(String::as_str)
            != Some(RFC7523_JWT_BEARER_ASSERTION_TYPE)
        {
            return (
                "400 Bad Request",
                json!({"error": "unsupported_grant_type"}).to_string(),
            );
        }
        let client_id_param = form.get("client_id").cloned();
        let Some(assertion) = form.get("client_assertion").cloned() else {
            return invalid_client_credentials();
        };
        let Some(claims) = decode_jwt_part(&assertion, 1) else {
            return invalid_client("Failed to parse JWT");
        };
        let iss = claims.get("iss").and_then(Value::as_str).unwrap_or("");
        let sub = claims.get("sub").and_then(Value::as_str).unwrap_or("");

        // Controller: the installation's client bound to the host issuer and the controller's
        // subject (Keycloak `kubernetes` identity provider: reuse permitted, at most 3600 s old
        // *(unverified)*, SPEC.md §14.1 U5).
        if iss == st.expected_controller_issuer {
            if grant_type != Some("client_credentials") {
                return (
                    "400 Bad Request",
                    json!({"error": "unsupported_grant_type"}).to_string(),
                );
            }
            if sub != CONTROLLER_SA_SUBJECT {
                return invalid_client_credentials();
            }
            if client_id_param.as_deref() != Some(st.controller_client_id.as_str()) {
                return invalid_client("client_id parameter does not match authenticated client");
            }
            let ctrl_jwks = st.controller_public_jwks.clone();
            let MockKeycloakState { used_jtis, .. } = &mut *st;
            if let Err(refusal) = validate_federated_assertion(
                &assertion,
                &ctrl_jwks,
                &expected_aud,
                3_600,
                true,
                used_jtis,
            ) {
                return refusal;
            }
            st.metrics.token_exchanges += 1;
            let seq = st.next_token_seq;
            st.next_token_seq += 1;
            let tok = format!("mock-keycloak-admin-bearer-token-secret-{seq:06}");
            // Only a token requested with the admin scope opens the admin API (Keycloak 26.8.2).
            let scopes = form.get("scope").map(String::as_str).unwrap_or("");
            if scopes.split(' ').any(|s| s == ADMIN_API_SCOPE) {
                st.valid_admin_tokens.push(tok.clone());
            }
            return (
                "200 OK",
                json!({"access_token": tok, "token_type": "Bearer", "expires_in": 300}).to_string(),
            );
        }

        // Workload / token-exchange client: identity provider by issuer, then unique client by
        // (alias, subject) mirroring Keycloak 26.8.2 `DefaultAlternativeLookupProvider` (which
        // throws `Multiple clients matches attributes` -> 401 when >1 enabled clients match).
        let idp = st
            .idps
            .values()
            .find(|p| {
                matches!(
                    p.get("providerId").and_then(Value::as_str),
                    Some("oidc" | "keycloak-oidc")
                ) && p.get("enabled").and_then(Value::as_bool) == Some(true)
                    && idp_config_str(p, "supportsClientAssertions") == Some("true")
                    && idp_config_str(p, "issuer") == Some(iss)
            })
            .cloned();
        let client = if st.global_issuer_fault {
            client_id_param.as_deref().and_then(|cid| {
                st.clients
                    .values()
                    .find(|c| c.get("clientId").and_then(Value::as_str) == Some(cid))
                    .cloned()
            })
        } else {
            idp.as_ref().and_then(|p| {
                let alias = p.get("alias").and_then(Value::as_str)?;
                let mut matches = st.clients.values().filter(|c| {
                    let attrs = c.get("attributes").and_then(Value::as_object);
                    let attr = |k: &str| attrs.and_then(|a| a.get(k)).and_then(Value::as_str);
                    c.get("enabled").and_then(Value::as_bool) == Some(true)
                        && attr("jwt.credential.issuer") == Some(alias)
                        && attr("jwt.credential.sub") == Some(sub)
                });
                let first = matches.next()?;
                if matches.next().is_some() {
                    // Mirrors Keycloak 26.8.2 `DefaultAlternativeLookupProvider`: >1 matches -> 401!
                    return None;
                }
                Some(first.clone())
            })
        };
        let (Some(idp), Some(client)) = (idp, client) else {
            st.metrics.workload_assertions_rejected += 1;
            return invalid_client_credentials();
        };
        let found_client_id = client
            .get("clientId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if client
            .get("clientAuthenticatorType")
            .and_then(Value::as_str)
            != Some("federated-jwt")
        {
            st.metrics.workload_assertions_rejected += 1;
            return invalid_client_credentials();
        }
        if client_id_param
            .as_deref()
            .is_some_and(|cid| cid != found_client_id)
        {
            st.metrics.workload_assertions_rejected += 1;
            return invalid_client("client_id parameter does not match authenticated client");
        }
        let Some(keys) = idp_config_str(&idp, "publicKeySignatureVerifier")
            .filter(|_| idp_config_str(&idp, "useJwksUrl") == Some("false"))
            .and_then(|raw| PublicJwks::parse_and_validate(raw.as_bytes()).ok())
        else {
            st.metrics.workload_assertions_rejected += 1;
            return invalid_client_credentials();
        };
        let max_age = idp_config_str(&idp, "fedClientAssertionMaxExp")
            .and_then(|v| v.parse().ok())
            .unwrap_or(300);
        let reuse = idp_config_str(&idp, "supportsClientAssertionReuse") == Some("true");
        let MockKeycloakState { used_jtis, .. } = &mut *st;
        if let Err(refusal) = validate_federated_assertion(
            &assertion,
            &keys,
            &expected_aud,
            max_age,
            reuse,
            used_jtis,
        ) {
            st.metrics.workload_assertions_rejected += 1;
            return refusal;
        }
        if grant_type == Some(RFC8693_TOKEN_EXCHANGE_GRANT_TYPE) {
            return handle_mock_standard_token_exchange(&st, &client, &found_client_id, &form);
        }
        let grant_refusal = if client.get("publicClient").and_then(Value::as_bool) != Some(false) {
            Some("Public client not allowed to retrieve service account")
        } else if client
            .get("serviceAccountsEnabled")
            .and_then(Value::as_bool)
            != Some(true)
        {
            Some("Client not enabled to retrieve service account")
        } else {
            None
        };
        if let Some(description) = grant_refusal {
            st.metrics.workload_assertions_rejected += 1;
            return (
                "401 Unauthorized",
                json!({"error": "unauthorized_client", "error_description": description})
                    .to_string(),
            );
        }
        st.metrics.workload_assertions_accepted += 1;
        let seq = st.next_token_seq;
        st.next_token_seq += 1;
        return (
            "200 OK",
            json!({
                "access_token": format!("workload-token-{found_client_id}-{seq}"),
                "token_type": "Bearer",
                "expires_in": 300,
            })
            .to_string(),
        );
    }

    // 2. Admin REST API (requires valid Bearer token exchanged via RFC 7523)
    if !path.starts_with(&admin_prefix) {
        return (
            "404 Not Found",
            json!({"error": "route_not_found"}).to_string(),
        );
    }
    if st.force_next_admin_401 {
        st.force_next_admin_401 = false;
        return (
            "401 Unauthorized",
            json!({"error": "token_expired"}).to_string(),
        );
    }
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !st.valid_admin_tokens.iter().any(|t| t == bearer) {
        return (
            "401 Unauthorized",
            json!({"error": "unauthorized"}).to_string(),
        );
    }

    if path == idps_prefix || path.starts_with(&format!("{idps_prefix}/")) {
        return route_mock_idps(&mut st, method, path, &idps_prefix, body);
    }

    let group_by_path_prefix = format!("{admin_prefix}group-by-path/");
    if method == "GET"
        && let Some(raw_group_path) = path.strip_prefix(&group_by_path_prefix)
    {
        st.metrics.group_lookups += 1;
        if let Some(override_val) = st.override_group_by_path.clone() {
            return ("200 OK", override_val.to_string());
        }
        let decoded_path = format!(
            "/{}",
            raw_group_path
                .split('/')
                .map(url_decode)
                .collect::<Vec<_>>()
                .join("/")
        );
        return match st.groups.get(&decoded_path) {
            Some(group_obj) => ("200 OK", Value::Object(group_obj.clone()).to_string()),
            None => (
                "404 Not Found",
                json!({"error": "Could not find group by path"}).to_string(),
            ),
        };
    }

    let groups_prefix = format!("{admin_prefix}groups/");
    if let Some(rest) = path.strip_prefix(&groups_prefix) {
        if let Some((raw_gid, sub)) = rest.split_once('/') {
            let gid = url_decode(raw_gid);
            let Some(parent_path) = st
                .groups
                .values()
                .find(|g| g.get("id").and_then(Value::as_str) == Some(gid.as_str()))
                .and_then(|g| g.get("path").and_then(Value::as_str))
                .map(str::to_owned)
            else {
                return (
                    "404 Not Found",
                    json!({"error": "Could not find group"}).to_string(),
                );
            };
            if sub == "children" {
                if method == "GET" {
                    st.metrics.group_lookups += 1;
                    if st.fgap_v2_hide_children {
                        return ("200 OK", "[]".to_owned());
                    }
                    let q = parse_form_urlencoded(query);
                    let first = q
                        .get("first")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let max = q
                        .get("max")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(usize::MAX);
                    let prefix = format!("{parent_path}/");
                    let mut children: Vec<Value> = st
                        .groups
                        .iter()
                        .filter_map(|(full_path, obj)| {
                            let tail = full_path.strip_prefix(&prefix)?;
                            if tail.contains('/') || tail.is_empty() {
                                return None;
                            }
                            let mut cloned = obj.clone();
                            cloned
                                .entry("parentId".to_owned())
                                .or_insert_with(|| Value::String(gid.clone()));
                            let sub_prefix = format!("{full_path}/");
                            let sub_count = st
                                .groups
                                .keys()
                                .filter(|k| k.starts_with(&sub_prefix))
                                .count();
                            cloned.insert(
                                "subGroupCount".to_owned(),
                                Value::Number(serde_json::Number::from(sub_count as u64)),
                            );
                            Some(Value::Object(cloned))
                        })
                        .collect();
                    let sliced: Vec<Value> = children.drain(..).skip(first).take(max).collect();
                    return ("200 OK", Value::Array(sliced).to_string());
                }
                if method == "POST" {
                    if let Some(forced) = st.force_group_create_status {
                        return (forced, json!({"error": "forced_group_error"}).to_string());
                    }
                    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) else {
                        return (
                            "400 Bad Request",
                            json!({"error": "invalid_json"}).to_string(),
                        );
                    };
                    let Some(name) = obj
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        return (
                            "400 Bad Request",
                            json!({"error": "missing_group_name"}).to_string(),
                        );
                    };
                    let child_path = format!("{parent_path}/{name}");
                    if st.groups.contains_key(&child_path) {
                        return (
                            "409 Conflict",
                            json!({"errorMessage": format!("Sibling group named '{name}' already exists.")})
                                .to_string(),
                        );
                    }
                    let child_gid = format!("kc-group-uuid-{}", st.next_group_uuid_seq);
                    st.next_group_uuid_seq += 1;
                    let mut child = Map::new();
                    child.insert("id".to_owned(), Value::String(child_gid));
                    child.insert("name".to_owned(), Value::String(name.to_owned()));
                    child.insert("path".to_owned(), Value::String(child_path.clone()));
                    child.insert("parentId".to_owned(), Value::String(gid));
                    st.groups.insert(child_path, child.clone());
                    st.metrics.group_creates += 1;
                    return ("201 Created", Value::Object(child).to_string());
                }
            }
            if sub == "members" && method == "GET" {
                let q = parse_form_urlencoded(query);
                let first = q
                    .get("first")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let max = q
                    .get("max")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(usize::MAX);
                let member_ids: Vec<String> = st
                    .group_members
                    .get(&gid)
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default();
                let items: Vec<Value> = member_ids
                    .into_iter()
                    .skip(first)
                    .take(max)
                    .map(|uid| {
                        st.users
                            .get(&uid)
                            .map(|u| Value::Object(u.clone()))
                            .unwrap_or_else(|| json!({"id": uid, "username": uid}))
                    })
                    .collect();
                return ("200 OK", Value::Array(items).to_string());
            }
        } else if method == "DELETE" && !rest.is_empty() {
            let gid = url_decode(rest);
            let found_path = st
                .groups
                .iter()
                .find(|(_, g)| g.get("id").and_then(Value::as_str) == Some(gid.as_str()))
                .map(|(p, _)| p.clone());
            let Some(group_path) = found_path else {
                return (
                    "404 Not Found",
                    json!({"error": "Could not find group"}).to_string(),
                );
            };
            st.groups.remove(&group_path);
            st.group_members.remove(&gid);
            st.metrics.group_deletes += 1;
            st.metrics.deleted_group_paths.push(group_path);
            return ("204 No Content", String::new());
        }
    }

    let users_path = format!("{admin_prefix}users");
    if method == "GET" && path == users_path {
        let q = parse_form_urlencoded(query);
        let target_username = q.get("username").map(String::as_str);
        let exact = q.get("exact").is_some_and(|v| v == "true");
        let matched: Vec<Value> = st
            .users
            .values()
            .filter(|u| match target_username {
                Some(want) => u
                    .get("username")
                    .and_then(Value::as_str)
                    .is_some_and(|got| {
                        if exact {
                            got == want
                        } else {
                            got.contains(want)
                        }
                    }),
                None => true,
            })
            .map(|u| Value::Object(u.clone()))
            .collect();
        return ("200 OK", Value::Array(matched).to_string());
    }
    let users_prefix = format!("{admin_prefix}users/");
    if let Some(rest) = path.strip_prefix(&users_prefix) {
        if let Some((raw_uid, sub)) = rest.split_once('/') {
            let uid = url_decode(raw_uid);
            if let Some(raw_gid) = sub.strip_prefix("groups/") {
                let gid = url_decode(raw_gid);
                let Some(group_path) = st
                    .groups
                    .iter()
                    .find(|(_, g)| g.get("id").and_then(Value::as_str) == Some(gid.as_str()))
                    .map(|(p, _)| p.clone())
                else {
                    return (
                        "404 Not Found",
                        json!({"error": "Could not find group"}).to_string(),
                    );
                };
                if !st.users.contains_key(&uid) {
                    return (
                        "404 Not Found",
                        json!({"error": "Could not find user"}).to_string(),
                    );
                }
                if method == "PUT" {
                    st.group_members.entry(gid).or_default().insert(uid);
                    st.metrics.group_member_adds += 1;
                    st.metrics.membership_touched_group_paths.push(group_path);
                    return ("204 No Content", String::new());
                }
                if method == "DELETE" {
                    if let Some(set) = st.group_members.get_mut(&gid) {
                        set.remove(&uid);
                    }
                    st.metrics.group_member_removes += 1;
                    st.metrics.membership_touched_group_paths.push(group_path);
                    return ("204 No Content", String::new());
                }
            }
        } else if method == "GET" && !rest.is_empty() {
            let uid = url_decode(rest);
            return match st.users.get(&uid) {
                Some(user_obj) => ("200 OK", Value::Object(user_obj.clone()).to_string()),
                None => (
                    "404 Not Found",
                    json!({"error": "Could not find user"}).to_string(),
                ),
            };
        }
    }

    let default_realm_scopes_path =
        format!("/admin/realms/{}/default-default-client-scopes", st.realm);
    if method == "GET" && path == default_realm_scopes_path {
        let items: Vec<Value> = st
            .default_realm_scopes
            .iter()
            .map(|name| {
                json!({
                    "id": scope_id_for_name(&st.realm_scopes, name),
                    "name": name,
                    "protocol": "openid-connect",
                })
            })
            .collect();
        return ("200 OK", Value::Array(items).to_string());
    }

    if path == client_scopes_path {
        if method == "GET" {
            return (
                "200 OK",
                Value::Array(
                    st.realm_scopes
                        .iter()
                        .map(|s| Value::Object(s.clone()))
                        .collect(),
                )
                .to_string(),
            );
        }
        if method == "POST" {
            let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
                return (
                    "400 Bad Request",
                    json!({"error": "invalid_json"}).to_string(),
                );
            };
            let Some(name) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
                return (
                    "400 Bad Request",
                    json!({"error": "missing_scope_name"}).to_string(),
                );
            };
            if st
                .realm_scopes
                .iter()
                .any(|s| s.get("name").and_then(Value::as_str) == Some(name.as_str()))
            {
                return (
                    "409 Conflict",
                    json!({"error": "client_scope_exists"}).to_string(),
                );
            }
            let sid = format!("kc-scope-dyn-{}", st.next_scope_uuid_seq);
            st.next_scope_uuid_seq += 1;
            obj.insert("id".to_owned(), Value::String(sid));
            obj.entry("protocol".to_owned())
                .or_insert_with(|| Value::String("openid-connect".to_owned()));
            obj.entry("attributes".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            obj.entry("protocolMappers".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            st.realm_scopes.push(obj);
            st.metrics.admin_creates += 1;
            return ("201 Created", String::new());
        }
    }

    if let Some(rest) = path.strip_prefix(&format!("{client_scopes_path}/")) {
        if let Some((raw_sid, sub)) = rest.split_once('/') {
            let sid = url_decode(raw_sid);
            let Some(scope) = st
                .realm_scopes
                .iter_mut()
                .find(|s| s.get("id").and_then(Value::as_str) == Some(sid.as_str()))
            else {
                return ("404 Not Found", json!({"error": "not_found"}).to_string());
            };
            if sub == "protocol-mappers/models" && method == "GET" {
                let mappers = scope
                    .get("protocolMappers")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                return ("200 OK", Value::Array(mappers).to_string());
            }
            if let Some(raw_mid) = sub.strip_prefix("protocol-mappers/models/")
                && method == "DELETE"
            {
                let mid = url_decode(raw_mid);
                if let Some(Value::Array(arr)) = scope.get_mut("protocolMappers") {
                    let before = arr.len();
                    arr.retain(|m| m.get("id").and_then(Value::as_str) != Some(mid.as_str()));
                    if arr.len() < before {
                        st.metrics.mapper_deletes += 1;
                        return ("204 No Content", String::new());
                    }
                }
                return ("404 Not Found", json!({"error": "not_found"}).to_string());
            }
        } else if method == "PUT" {
            let sid = url_decode(rest);
            let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
                return (
                    "400 Bad Request",
                    json!({"error": "invalid_json"}).to_string(),
                );
            };
            let Some(scope) = st
                .realm_scopes
                .iter_mut()
                .find(|s| s.get("id").and_then(Value::as_str) == Some(sid.as_str()))
            else {
                return ("404 Not Found", json!({"error": "not_found"}).to_string());
            };
            let existing_mappers = scope
                .get("protocolMappers")
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new()));
            obj.insert("id".to_owned(), Value::String(sid));
            obj.insert("protocolMappers".to_owned(), existing_mappers);
            *scope = obj;
            st.metrics.admin_updates += 1;
            return ("204 No Content", String::new());
        }
    }

    if method == "GET" && path == clients_prefix {
        st.metrics.admin_lookups += 1;
        let qp = parse_form_urlencoded(query);
        let filter_id = qp.get("clientId").map(String::as_str);
        let search_mode = qp.get("search").map(String::as_str) == Some("true");
        let omit_mappers = st.omit_mappers_in_client_list;
        let items: Vec<Value> = st
            .clients
            .values()
            .filter(|c| match filter_id {
                None => true,
                Some(target_id) => c
                    .get("clientId")
                    .and_then(Value::as_str)
                    .is_some_and(|cid| {
                        if search_mode {
                            cid.contains(target_id)
                        } else {
                            cid == target_id
                        }
                    }),
            })
            .cloned()
            .map(|mut obj| {
                // Keycloak returns a generated secret for every confidential client.
                if obj.get("publicClient").and_then(Value::as_bool) != Some(true) {
                    obj.insert(
                        "secret".to_owned(),
                        Value::String("kc-server-generated-unused".to_owned()),
                    );
                }
                if omit_mappers {
                    obj.remove("protocolMappers");
                    obj.remove("defaultClientScopes");
                    obj.remove("optionalClientScopes");
                }
                Value::Object(obj)
            })
            .collect();
        return ("200 OK", Value::Array(items).to_string());
    }

    if method == "POST" && path == clients_prefix {
        let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
            return (
                "400 Bad Request",
                json!({"error": "invalid_json"}).to_string(),
            );
        };
        if obj.contains_key("secret") {
            st.metrics.saw_secret_field_in_client_write = true;
        }
        let Some(cid) = obj
            .get("clientId")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return (
                "400 Bad Request",
                json!({"error": "missing_client_id"}).to_string(),
            );
        };
        if st
            .clients
            .values()
            .any(|c| c.get("clientId").and_then(Value::as_str) == Some(cid.as_str()))
        {
            return (
                "409 Conflict",
                json!({"error": "client_exists"}).to_string(),
            );
        }
        // Emulate Keycloak 26: if defaultClientScopes/optionalClientScopes are omitted on POST,
        // Keycloak attaches realm-default scopes automatically (including custom realm scopes).
        obj.entry("defaultClientScopes".to_owned())
            .or_insert_with(|| json!(["basic", "roles", "realm-kernel-scope"]));
        obj.entry("optionalClientScopes".to_owned())
            .or_insert_with(|| json!(["offline_access"]));
        if let Some(Value::Array(mappers)) = obj.get_mut("protocolMappers") {
            for mapper in mappers.iter_mut() {
                if let Value::Object(m_obj) = mapper
                    && !m_obj.contains_key("id")
                {
                    let mid = format!("kc-mapper-{}", st.next_mapper_uuid_seq);
                    st.next_mapper_uuid_seq += 1;
                    m_obj.insert("id".to_owned(), Value::String(mid));
                }
            }
        }
        let uuid = format!("kc-client-uuid-{}", st.next_client_uuid_seq);
        st.next_client_uuid_seq += 1;
        obj.insert("id".to_owned(), Value::String(uuid.clone()));
        st.clients.insert(uuid, obj);
        st.metrics.admin_creates += 1;
        return ("201 Created", String::new());
    }

    if let Some(rest) = path.strip_prefix(&format!("{clients_prefix}/")) {
        if let Some((raw_id, sub_path)) = rest.split_once('/') {
            let id = url_decode(raw_id);
            return route_mock_client_subresource(&mut st, method, &id, sub_path, body);
        }
        let id = url_decode(rest);
        if method == "PUT" {
            let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
                return (
                    "400 Bad Request",
                    json!({"error": "invalid_json"}).to_string(),
                );
            };
            if obj.contains_key("secret") {
                st.metrics.saw_secret_field_in_client_write = true;
            }
            let Some(existing) = st.clients.get(&id).cloned() else {
                return ("404 Not Found", json!({"error": "not_found"}).to_string());
            };
            // Match real Keycloak 26.8.2 (`RepresentationToModel.updateClient`): `PUT /clients/{id}`
            // ignores `protocolMappers`, `defaultClientScopes`, and `optionalClientScopes`; each is
            // mutated exclusively via its dedicated sub-resource.
            for sub_key in [
                "protocolMappers",
                "defaultClientScopes",
                "optionalClientScopes",
            ] {
                obj.remove(sub_key);
                if let Some(existing_val) = existing.get(sub_key).cloned() {
                    obj.insert(sub_key.to_owned(), existing_val);
                }
            }
            obj.insert("id".to_owned(), Value::String(id.clone()));
            st.clients.insert(id, obj);
            st.metrics.admin_updates += 1;
            return ("204 No Content", String::new());
        }
        if method == "DELETE" {
            if st.clients.remove(&id).is_some() {
                st.client_roles.remove(&id);
                st.scope_mappings
                    .retain(|(src, target), _| src != &id && target != &id);
                st.metrics.admin_deletes += 1;
                return ("204 No Content", String::new());
            }
            return (
                "404 Not Found",
                json!({"error": "Could not find client"}).to_string(),
            );
        }
    }

    (
        "404 Not Found",
        json!({"error": "route_not_found"}).to_string(),
    )
}

const MOCK_REALM_SCOPES: [(&str, &str); 5] = [
    ("kc-scope-basic", "basic"),
    ("kc-scope-roles", "roles"),
    ("kc-scope-kernel", "realm-kernel-scope"),
    ("kc-scope-admin", "kc-admin-api"),
    ("kc-scope-offline", "offline_access"),
];

/// Faithfully mirrors Keycloak 26.8.2 `StandardTokenExchangeProvider` + `TokenManager`
/// `restrictRequestedAudience` + `capExpirationBySubjectToken` + configured protocol mappers.
fn handle_mock_standard_token_exchange(
    st: &MockKeycloakState,
    client: &Map<String, Value>,
    client_id: &str,
    form: &BTreeMap<String, String>,
) -> (&'static str, String) {
    for forbidden in ["requested_subject", "requested_issuer", "subject_issuer"] {
        if form.contains_key(forbidden) {
            return (
                "400 Bad Request",
                json!({"error": "unsupported_grant_type", "error_description": format!("Parameter '{forbidden}' is not supported for standard token exchange")})
                    .to_string(),
            );
        }
    }
    let attrs = client.get("attributes").and_then(Value::as_object);
    let attr = |k: &str| attrs.and_then(|a| a.get(k)).and_then(Value::as_str);
    if client.get("publicClient").and_then(Value::as_bool) != Some(false) {
        return (
            "400 Bad Request",
            json!({"error": "invalid_client", "error_description": "Public client is not allowed to exchange token"})
                .to_string(),
        );
    }
    if attr(ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED) != Some("true") {
        return (
            "400 Bad Request",
            json!({"error": "unsupported_grant_type", "error_description": "Standard token exchange is not enabled for the requested client"})
                .to_string(),
        );
    }
    let Some(subject_token) = form.get("subject_token") else {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "Parameter 'subject_token' required for standard token exchange"})
                .to_string(),
        );
    };
    if form.get("subject_token_type").map(String::as_str) != Some(RFC8693_ACCESS_TOKEN_TYPE) {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "Invalid subject token type"})
                .to_string(),
        );
    }
    let requested_token_type = form
        .get("requested_token_type")
        .map(String::as_str)
        .unwrap_or(RFC8693_ACCESS_TOKEN_TYPE);
    let use_refresh = attr(ATTR_USE_REFRESH_TOKENS) != Some("false");
    let te_refresh_allowed = matches!(
        attr(ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED),
        Some("SAME_SESSION" | "SAME_SESSION_OR_TRANSIENT")
    );
    if requested_token_type != RFC8693_ACCESS_TOKEN_TYPE
        && !(requested_token_type == "urn:ietf:params:oauth:token-type:refresh_token"
            && use_refresh
            && te_refresh_allowed)
    {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "requested_token_type unsupported"})
                .to_string(),
        );
    }

    // Verify subject_token signature and issuer against mock realm signing key.
    let parts: Vec<&str> = subject_token.split('.').collect();
    if parts.len() != 3 {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "Invalid token"}).to_string(),
        );
    }
    let jwk = st.realm_signing_key.public_jwk_value();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    if !verify_rs256_against_public_jwk(
        &signing_input,
        parts[2],
        jwk["n"].as_str().unwrap_or(""),
        jwk["e"].as_str().unwrap_or(""),
    ) {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "Invalid token"}).to_string(),
        );
    }
    let Some(sub_claims) = decode_jwt_part(subject_token, 1) else {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "Invalid token"}).to_string(),
        );
    };
    let now = unix_now_secs();
    let sub_exp = sub_claims.get("exp").and_then(Value::as_u64).unwrap_or(0);
    if sub_claims.get("iss").and_then(Value::as_str) != Some(st.realm_issuer_url.as_str())
        || sub_exp <= now
    {
        return (
            "400 Bad Request",
            json!({"error": "invalid_request", "error_description": "Invalid token"}).to_string(),
        );
    }

    // `StandardTokenExchangeProvider.validateAudience`: requester must either be the token holder
    // (`azp == client_id`) or appear in `subject_token.aud`.
    let token_holder = sub_claims.get("azp").and_then(Value::as_str).unwrap_or("");
    let sub_aud_has_client = match sub_claims.get("aud") {
        Some(Value::String(s)) => s == client_id,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if token_holder != client_id && !sub_aud_has_client {
        return (
            "403 Forbidden",
            json!({"error": "access_denied", "error_description": "Client is not within the token audience"})
                .to_string(),
        );
    }

    let mut out_claims = Map::new();
    out_claims.insert("iss".to_owned(), Value::String(st.realm_issuer_url.clone()));
    out_claims.insert("azp".to_owned(), Value::String(client_id.to_owned()));
    out_claims.insert("iat".to_owned(), Value::from(now));
    out_claims.insert("nbf".to_owned(), Value::from(now));
    let has_basic = client
        .get("defaultClientScopes")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("basic")));
    if has_basic && let Some(sub) = sub_claims.get("sub").and_then(Value::as_str) {
        out_claims.insert("sub".to_owned(), Value::String(sub.to_owned()));
    }

    // Apply client's protocolMappers onto the exchanged access token.
    let mut audiences: Vec<String> = Vec::new();
    if let Some(mappers) = client.get("protocolMappers").and_then(Value::as_array) {
        for mapper in mappers {
            let Some(m) = mapper.as_object() else {
                continue;
            };
            let Some(cfg) = m.get("config").and_then(Value::as_object) else {
                continue;
            };
            if cfg.get("access.token.claim").and_then(Value::as_str) != Some("true") {
                continue;
            }
            match m.get("protocolMapper").and_then(Value::as_str) {
                Some("oidc-audience-mapper") => {
                    if let Some(c_aud) = cfg
                        .get("included.client.audience")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        audiences.push(c_aud.to_owned());
                    } else if let Some(custom) = cfg
                        .get("included.custom.audience")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        audiences.push(custom.to_owned());
                    }
                }
                Some("oidc-group-membership-mapper") => {
                    if let Some(claim_name) = cfg.get("claim.name").and_then(Value::as_str) {
                        let groups = sub_claims
                            .get("groups")
                            .cloned()
                            .unwrap_or_else(|| Value::Array(Vec::new()));
                        out_claims.insert(claim_name.to_owned(), groups);
                    }
                }
                Some("oidc-hardcoded-claim-mapper") => {
                    if let (Some(claim_name), Some(claim_val)) = (
                        cfg.get("claim.name").and_then(Value::as_str),
                        cfg.get("claim.value").and_then(Value::as_str),
                    ) {
                        let json_val = match cfg.get("jsonType.label").and_then(Value::as_str) {
                            Some("boolean") => Value::Bool(claim_val == "true"),
                            _ => Value::String(claim_val.to_owned()),
                        };
                        out_claims.insert(claim_name.to_owned(), json_val);
                    }
                }
                Some("oidc-usermodel-client-role-mapper") => {
                    if let Some(claim_name) = cfg.get("claim.name").and_then(Value::as_str)
                        && let Some(roles_val) = sub_claims.get(claim_name)
                    {
                        out_claims.insert(claim_name.to_owned(), roles_val.clone());
                    }
                }
                _ => {}
            }
        }
    }

    // `AbstractTokenExchangeProvider.getTargetAudienceClients()` + `TokenManager.restrictRequestedAudience`
    // + `StandardTokenExchangeProvider.checkRequestedAudiences`: any explicit `audience` form
    // parameter MUST resolve to an enabled realm client (`400 invalid_client` if absent/disabled)
    // AND remain present in the access token's `aud` claim after protocol mappers run!
    if let Some(req_aud) = form.get("audience").filter(|s| !s.is_empty()) {
        let Some(target_client) = st
            .clients
            .values()
            .find(|c| c.get("clientId").and_then(Value::as_str) == Some(req_aud.as_str()))
        else {
            return (
                "400 Bad Request",
                json!({"error": "invalid_client", "error_description": "Audience not found"})
                    .to_string(),
            );
        };
        if target_client.get("enabled").and_then(Value::as_bool) != Some(true) {
            return (
                "400 Bad Request",
                json!({"error": "invalid_client", "error_description": "Client disabled"})
                    .to_string(),
            );
        }
        audiences.retain(|a| a == req_aud);
        if !audiences.iter().any(|a| a == req_aud) {
            return (
                "400 Bad Request",
                json!({"error": "invalid_request", "error_description": format!("Requested audience not available: {req_aud}")})
                    .to_string(),
            );
        }
    }
    if audiences.len() == 1 {
        out_claims.insert("aud".to_owned(), Value::String(audiences[0].clone()));
    } else if !audiences.is_empty() {
        out_claims.insert(
            "aud".to_owned(),
            Value::Array(audiences.into_iter().map(Value::String).collect()),
        );
    }

    let lifespan: u64 = attr(ATTR_ACCESS_TOKEN_LIFESPAN)
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let mut exp = now + lifespan;
    let allow_after_subject =
        attr(ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT) == Some("true");
    if !allow_after_subject && exp > sub_exp {
        exp = sub_exp;
    }
    out_claims.insert("exp".to_owned(), Value::from(exp));

    let access_token = st
        .realm_signing_key
        .sign_rs256_jwt(&Value::Object(out_claims));
    (
        "200 OK",
        json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "issued_token_type": RFC8693_ACCESS_TOKEN_TYPE,
            "expires_in": exp.saturating_sub(now),
        })
        .to_string(),
    )
}

fn scope_id_for_name(realm_scopes: &[Map<String, Value>], name: &str) -> String {
    realm_scopes
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|s| s.get("id").and_then(Value::as_str))
        .map_or_else(|| format!("kc-scope-{name}"), str::to_owned)
}

fn scope_name_for_id<'a>(
    realm_scopes: &'a [Map<String, Value>],
    scope_id: &str,
) -> Option<&'a str> {
    realm_scopes
        .iter()
        .find(|s| s.get("id").and_then(Value::as_str) == Some(scope_id))
        .and_then(|s| s.get("name").and_then(Value::as_str))
}

/// `/clients/{id}/protocol-mappers/models`, `/clients/{id}/{default,optional}-client-scopes`,
/// `/clients/{id}/roles`, and `/clients/{id}/scope-mappings/clients/{target}` sub-resource routes
/// matching Keycloak 26.8.2.
fn route_mock_client_subresource(
    st: &mut MockKeycloakState,
    method: &str,
    client_id: &str,
    sub_path: &str,
    body: &[u8],
) -> (&'static str, String) {
    let not_found = || ("404 Not Found", json!({"error": "not_found"}).to_string());
    if !st.clients.contains_key(client_id) {
        return not_found();
    }
    if sub_path == "roles" {
        match method {
            "GET" => {
                let roles = st
                    .client_roles
                    .get(client_id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(Value::Object)
                    .collect();
                return ("200 OK", Value::Array(roles).to_string());
            }
            "POST" => {
                let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "invalid_json"}).to_string(),
                    );
                };
                let Some(name) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "missing_role_name"}).to_string(),
                    );
                };
                let dup = st.client_roles.get(client_id).is_some_and(|roles| {
                    roles
                        .iter()
                        .any(|r| r.get("name").and_then(Value::as_str) == Some(name.as_str()))
                });
                if dup {
                    return (
                        "409 Conflict",
                        json!({"errorMessage": "Role already exists"}).to_string(),
                    );
                }
                let rid = format!("kc-role-{}", st.next_role_uuid_seq);
                st.next_role_uuid_seq += 1;
                obj.insert("id".to_owned(), Value::String(rid));
                obj.insert("clientRole".to_owned(), Value::Bool(true));
                obj.insert(
                    "containerId".to_owned(),
                    Value::String(client_id.to_owned()),
                );
                st.client_roles
                    .entry(client_id.to_owned())
                    .or_default()
                    .push(obj);
                return ("201 Created", String::new());
            }
            _ => return not_found(),
        }
    }
    if let Some(raw_role_name) = sub_path.strip_prefix("roles/") {
        let role_name = url_decode(raw_role_name);
        if method == "DELETE" {
            let Some(roles) = st.client_roles.get_mut(client_id) else {
                return not_found();
            };
            let before = roles.len();
            roles.retain(|r| r.get("name").and_then(Value::as_str) != Some(role_name.as_str()));
            if roles.len() == before {
                return not_found();
            }
            for ((_, target), mapped) in &mut st.scope_mappings {
                if target == client_id {
                    mapped.retain(|r| {
                        r.get("name").and_then(Value::as_str) != Some(role_name.as_str())
                    });
                }
            }
            return ("204 No Content", String::new());
        }
        return not_found();
    }
    if let Some(raw_target_id) = sub_path.strip_prefix("scope-mappings/clients/") {
        let target_id = url_decode(raw_target_id);
        if !st.clients.contains_key(&target_id) {
            return not_found();
        }
        let key = (client_id.to_owned(), target_id);
        match method {
            "GET" => {
                let mapped: Vec<Value> = st
                    .scope_mappings
                    .get(&key)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(Value::Object)
                    .collect();
                return ("200 OK", Value::Array(mapped).to_string());
            }
            "POST" => {
                let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(body) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "invalid_json"}).to_string(),
                    );
                };
                let entry = st.scope_mappings.entry(key).or_default();
                for item in items {
                    if let Value::Object(obj) = item
                        && let Some(name) = obj.get("name").and_then(Value::as_str)
                        && !entry.iter().any(|existing| {
                            existing.get("name").and_then(Value::as_str) == Some(name)
                        })
                    {
                        entry.push(obj);
                    }
                }
                return ("204 No Content", String::new());
            }
            "DELETE" => {
                let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(body) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "invalid_json"}).to_string(),
                    );
                };
                let remove_names: BTreeSet<&str> = items
                    .iter()
                    .filter_map(|v| v.get("name").and_then(Value::as_str))
                    .collect();
                if let Some(entry) = st.scope_mappings.get_mut(&key) {
                    entry.retain(|r| {
                        r.get("name")
                            .and_then(Value::as_str)
                            .is_none_or(|n| !remove_names.contains(n))
                    });
                }
                return ("204 No Content", String::new());
            }
            _ => return not_found(),
        }
    }
    for (prefix, field) in [
        ("default-client-scopes", "defaultClientScopes"),
        ("optional-client-scopes", "optionalClientScopes"),
    ] {
        if sub_path == prefix && method == "GET" {
            let names: Vec<String> = st
                .clients
                .get(client_id)
                .and_then(|c| c.get(field))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let items: Vec<Value> = names
                .into_iter()
                .map(|n| json!({"id": scope_id_for_name(&st.realm_scopes, &n), "name": n}))
                .collect();
            return ("200 OK", Value::Array(items).to_string());
        }
        if let Some(raw_scope_id) = sub_path.strip_prefix(&format!("{prefix}/")) {
            let scope_id = url_decode(raw_scope_id);
            let Some(scope_name) =
                scope_name_for_id(&st.realm_scopes, &scope_id).map(str::to_owned)
            else {
                return not_found();
            };
            let client = st.clients.get_mut(client_id).unwrap();
            let arr = client
                .entry(field.to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            let Some(vec) = arr.as_array_mut() else {
                return not_found();
            };
            match method {
                "PUT" => {
                    if !vec.iter().any(|v| v.as_str() == Some(scope_name.as_str())) {
                        vec.push(Value::String(scope_name));
                    }
                    st.metrics.scope_adds += 1;
                    return ("204 No Content", String::new());
                }
                "DELETE" => {
                    vec.retain(|v| v.as_str() != Some(scope_name.as_str()));
                    st.metrics.scope_deletes += 1;
                    return ("204 No Content", String::new());
                }
                _ => return not_found(),
            }
        }
    }
    if sub_path == "protocol-mappers/models" {
        match method {
            "GET" => {
                let mappers = st
                    .clients
                    .get(client_id)
                    .and_then(|c| c.get("protocolMappers"))
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                return ("200 OK", mappers.to_string());
            }
            "POST" => {
                let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "invalid_json"}).to_string(),
                    );
                };
                let Some(name) = obj.get("name").and_then(Value::as_str).map(str::to_owned) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "missing_mapper_name"}).to_string(),
                    );
                };
                let existing_names_dup = st
                    .clients
                    .get(client_id)
                    .and_then(|c| c.get("protocolMappers"))
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|m| m.get("name").and_then(Value::as_str) == Some(name.as_str()))
                    });
                if existing_names_dup {
                    return (
                        "409 Conflict",
                        json!({"errorMessage": "Protocol mapper exists with same name"})
                            .to_string(),
                    );
                }
                let mid = format!("kc-mapper-{}", st.next_mapper_uuid_seq);
                st.next_mapper_uuid_seq += 1;
                obj.insert("id".to_owned(), Value::String(mid));
                let client = st.clients.get_mut(client_id).unwrap();
                let entry = client
                    .entry("protocolMappers".to_owned())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Value::Array(arr) = entry {
                    arr.push(Value::Object(obj));
                }
                st.metrics.mapper_creates += 1;
                return ("201 Created", String::new());
            }
            _ => return not_found(),
        }
    }
    if let Some(raw_mapper_id) = sub_path.strip_prefix("protocol-mappers/models/") {
        let mapper_id = url_decode(raw_mapper_id);
        match method {
            "PUT" => {
                let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(body) else {
                    return (
                        "400 Bad Request",
                        json!({"error": "invalid_json"}).to_string(),
                    );
                };
                obj.insert("id".to_owned(), Value::String(mapper_id.clone()));
                let client = st.clients.get_mut(client_id).unwrap();
                let Some(Value::Array(arr)) = client.get_mut("protocolMappers") else {
                    return not_found();
                };
                let Some(slot) = arr
                    .iter_mut()
                    .find(|m| m.get("id").and_then(Value::as_str) == Some(mapper_id.as_str()))
                else {
                    return not_found();
                };
                *slot = Value::Object(obj);
                st.metrics.mapper_updates += 1;
                return ("204 No Content", String::new());
            }
            "DELETE" => {
                let client = st.clients.get_mut(client_id).unwrap();
                let Some(Value::Array(arr)) = client.get_mut("protocolMappers") else {
                    return not_found();
                };
                let before = arr.len();
                arr.retain(|m| m.get("id").and_then(Value::as_str) != Some(mapper_id.as_str()));
                if arr.len() == before {
                    return not_found();
                }
                st.metrics.mapper_deletes += 1;
                return ("204 No Content", String::new());
            }
            _ => return not_found(),
        }
    }
    not_found()
}

/// `identity-provider/instances` routes; Keycloak refuses a second client-assertion provider
/// with the same issuer (`400`).
fn route_mock_idps(
    st: &mut MockKeycloakState,
    method: &str,
    path: &str,
    idps_prefix: &str,
    body: &[u8],
) -> (&'static str, String) {
    let not_found = || {
        (
            "404 Not Found",
            json!({"error": "HTTP 404 Not Found"}).to_string(),
        )
    };
    let alias = path
        .strip_prefix(&format!("{idps_prefix}/"))
        .map(url_decode);
    let parsed = || match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(obj)) => Some(obj),
        _ => None,
    };
    let issuer_taken = |st: &MockKeycloakState, obj: &Map<String, Value>| {
        let own_alias = obj.get("alias").and_then(Value::as_str);
        let issuer = idp_config_str(obj, "issuer");
        st.idps.values().any(|p| {
            p.get("alias").and_then(Value::as_str) != own_alias
                && idp_config_str(p, "supportsClientAssertions") == Some("true")
                && idp_config_str(p, "issuer") == issuer
        })
    };
    let duplicate_issuer = || {
        (
            "400 Bad Request",
            json!({"errorMessage": "Issuer URL already used"}).to_string(),
        )
    };
    // Keycloak 26.8.2 refuses a provider that validates signatures from a JWKS URL it lacks.
    let refused_config = |obj: &Map<String, Value>| {
        (idp_config_str(obj, "useJwksUrl") == Some("true")
            && idp_config_str(obj, "validateSignature") == Some("true")
            && idp_config_str(obj, "jwksUrl").is_none_or(str::is_empty))
        .then(|| {
            (
                "400 Bad Request",
                json!({"errorMessage": "JWKS URL is required when 'Validate signatures' enabled and 'Use JWKS URL' enabled"})
                    .to_string(),
            )
        })
    };

    match (method, alias) {
        ("POST", None) => {
            let Some(mut obj) = parsed() else {
                return (
                    "400 Bad Request",
                    json!({"error": "invalid_json"}).to_string(),
                );
            };
            let Some(new_alias) = obj.get("alias").and_then(Value::as_str).map(str::to_owned)
            else {
                return (
                    "400 Bad Request",
                    json!({"error": "missing_alias"}).to_string(),
                );
            };
            if st.idps.contains_key(&new_alias) {
                return (
                    "409 Conflict",
                    json!({"errorMessage": "exists"}).to_string(),
                );
            }
            if let Some(refusal) = refused_config(&obj) {
                return refusal;
            }
            if issuer_taken(st, &obj) {
                return duplicate_issuer();
            }
            obj.insert(
                "internalId".to_owned(),
                Value::String(format!("kc-idp-{new_alias}")),
            );
            st.idps.insert(new_alias, obj);
            st.metrics.idp_creates += 1;
            ("201 Created", String::new())
        }
        ("GET", Some(alias)) => {
            st.metrics.idp_lookups += 1;
            st.idps.get(&alias).map_or_else(not_found, |obj| {
                ("200 OK", Value::Object(obj.clone()).to_string())
            })
        }
        ("PUT", Some(alias)) => {
            let Some(mut obj) = parsed() else {
                return (
                    "400 Bad Request",
                    json!({"error": "invalid_json"}).to_string(),
                );
            };
            if !st.idps.contains_key(&alias) {
                return not_found();
            }
            obj.insert("alias".to_owned(), Value::String(alias.clone()));
            if let Some(refusal) = refused_config(&obj) {
                return refusal;
            }
            if issuer_taken(st, &obj) {
                return duplicate_issuer();
            }
            st.idps.insert(alias, obj);
            st.metrics.idp_updates += 1;
            ("204 No Content", String::new())
        }
        ("DELETE", Some(alias)) => {
            if st.idps.remove(&alias).is_some() {
                st.metrics.idp_deletes += 1;
                ("204 No Content", String::new())
            } else {
                not_found()
            }
        }
        _ => not_found(),
    }
}

fn decode_jwt_part(jwt: &str, index: usize) -> Option<Value> {
    let part = jwt.split('.').nth(index)?;
    serde_json::from_slice(&b64url_decode(part).ok()?).ok()
}

/// Mirrors Keycloak 26.8.2 `FederatedJWTClientValidator` once the client is found: signature by a
/// key of the provider (`401`), then exactly one audience equal to the realm issuer, activity,
/// age `now - iat <= max_age_secs` and single use of `jti` (each `400`).
fn validate_federated_assertion(
    jwt: &str,
    keys: &PublicJwks,
    expected_aud: &str,
    max_age_secs: u64,
    reuse_permitted: bool,
    used_jtis: &mut BTreeSet<String>,
) -> Result<(), (&'static str, String)> {
    let mut parts = jwt.split('.');
    let (Some(h_b64), Some(p_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid_client("Failed to parse JWT"));
    };
    let (Some(header), Some(payload)) = (decode_jwt_part(jwt, 0), decode_jwt_part(jwt, 1)) else {
        return Err(invalid_client("Failed to parse JWT"));
    };
    // Keycloak cannot read a token whose time claims are not integers and refuses it as `401`.
    if ["exp", "nbf", "iat"]
        .iter()
        .any(|claim| payload.get(*claim).is_some_and(|v| v.as_u64().is_none()))
    {
        return Err(invalid_client_credentials());
    }

    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(invalid_client("Invalid signature algorithm"));
    }
    let kid = header.get("kid").and_then(Value::as_str).unwrap_or("");
    let signed_by_provider = keys.keys().iter().any(|jwk| {
        jwk.kid == kid
            && matches!(&jwk.material, workspace_controller::identity::JwkKeyMaterial::Rsa { n, e, alg }
                if alg == "RS256" && verify_rs256_against_public_jwk(&format!("{h_b64}.{p_b64}"), sig_b64, n, e))
    });
    if !signed_by_provider {
        return Err(invalid_client_credentials());
    }

    // Every array item counts as an audience, also one that is not a string.
    let audiences: Vec<&Value> = match payload.get("aud") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single) => vec![single],
        None => Vec::new(),
    };
    if !audiences
        .iter()
        .any(|aud| aud.as_str() == Some(expected_aud))
    {
        return Err(invalid_client("Invalid token audience"));
    }
    if audiences.len() > 1 {
        return Err(invalid_client("Multiple audiences not allowed"));
    }

    let now = unix_now_secs();
    let Some(exp) = payload.get("exp").and_then(Value::as_u64) else {
        return Err(invalid_client("Token exp claim is required"));
    };
    let nbf = payload.get("nbf").and_then(Value::as_u64).unwrap_or(0);
    if now > exp || nbf > now {
        return Err(invalid_client("Token is not active"));
    }
    match payload.get("iat").and_then(Value::as_u64) {
        None if exp - now > max_age_secs => {
            return Err(invalid_client(
                "Token expiration is too far in the future and iat claim not present in token",
            ));
        }
        Some(iat) if iat > now => return Err(invalid_client("Token was issued in the future")),
        Some(iat) if now > iat + max_age_secs => {
            return Err(invalid_client(
                "Token was issued too far in the past to be used now",
            ));
        }
        _ => {}
    }
    if !reuse_permitted {
        let Some(jti) = payload.get("jti").and_then(Value::as_str) else {
            return Err(invalid_client("Token jti claim is required"));
        };
        if !used_jtis.insert(jti.to_owned()) {
            return Err(invalid_client("Token reuse detected"));
        }
    }
    Ok(())
}

async fn raw_http_post(
    addr: SocketAddr,
    path: &str,
    content_type: &str,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8(resp).unwrap();
    let status = text
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, resp_body)
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    out
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form_urlencoded(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(url_decode(k), url_decode(v));
    }
    out
}

// ============================================================================
// Test Helpers: Fake VirtualJwksFetcher, StreamIdentitySource, Log Capture, LeaseStore
// ============================================================================

#[derive(Clone, Default)]
struct MapJwksFetcher {
    responses: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    /// Optional countdown of transient `503` responses per Stream before serving `responses`.
    transient_failures: Arc<Mutex<BTreeMap<String, usize>>>,
    fetch_calls: Arc<AtomicUsize>,
    per_stream_calls: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl MapJwksFetcher {
    fn set_raw_jwks(&self, stream: &str, raw_json: Vec<u8>) {
        self.responses
            .lock()
            .unwrap()
            .insert(stream.to_owned(), raw_json);
    }

    fn set_keys(&self, stream: &str, keys: &[&TestRsaKeypair]) {
        let arr: Vec<Value> = keys.iter().map(|k| k.public_jwk_value()).collect();
        let bytes = serde_json::to_vec(&json!({ "keys": arr })).unwrap();
        self.set_raw_jwks(stream, bytes);
    }

    fn set_transient_failures(&self, stream: &str, count: usize) {
        self.transient_failures
            .lock()
            .unwrap()
            .insert(stream.to_owned(), count);
    }

    fn fetch_count(&self) -> usize {
        self.fetch_calls.load(Ordering::SeqCst)
    }

    fn stream_fetch_count(&self, stream: &str) -> usize {
        *self
            .per_stream_calls
            .lock()
            .unwrap()
            .get(stream)
            .unwrap_or(&0)
    }
}

impl VirtualJwksFetcher for MapJwksFetcher {
    async fn fetch_stream_jwks(&self, stream: &StreamName) -> Result<PublicJwks, IdentityError> {
        self.fetch_calls.fetch_add(1, Ordering::SeqCst);
        *self
            .per_stream_calls
            .lock()
            .unwrap()
            .entry(stream.as_str().to_owned())
            .or_insert(0) += 1;

        {
            let mut fails = self.transient_failures.lock().unwrap();
            if let Some(remaining) = fails.get_mut(stream.as_str())
                && *remaining > 0
            {
                *remaining -= 1;
                return Err(IdentityError::VirtualJwksFetchFailed {
                    stream: stream.as_str().to_owned(),
                    status_code: Some(503),
                });
            }
        }

        let raw = self
            .responses
            .lock()
            .unwrap()
            .get(stream.as_str())
            .cloned()
            .ok_or_else(|| IdentityError::VirtualJwksFetchFailed {
                stream: stream.as_str().to_owned(),
                status_code: Some(404),
            })?;
        PublicJwks::parse_and_validate(&raw)
    }
}

#[derive(Clone, Default)]
struct StaticStreamSource {
    streams: Arc<Mutex<Vec<StreamIdentityTarget>>>,
    /// Streams whose next access observation fails once.
    failing_once: Arc<Mutex<BTreeSet<String>>>,
}

impl StaticStreamSource {
    fn set(&self, targets: Vec<StreamIdentityTarget>) {
        *self.streams.lock().unwrap() = targets;
    }

    fn fail_access_once(&self, stream: &str) {
        self.failing_once.lock().unwrap().insert(stream.to_owned());
    }
}

impl StreamIdentitySource for StaticStreamSource {
    async fn list_streams(&self) -> Result<Vec<StreamIdentityTarget>, IdentityError> {
        Ok(self.streams.lock().unwrap().clone())
    }

    async fn observe_access(
        &self,
        targets: &[StreamIdentityTarget],
    ) -> BTreeMap<StreamName, Result<Option<String>, IdentityError>> {
        let mut failing = self.failing_once.lock().unwrap();
        targets
            .iter()
            .map(|t| {
                let observed = if failing.remove(t.stream.as_str()) {
                    Err(IdentityError::VirtualAccessSecretUnavailable {
                        stream: t.stream.as_str().to_owned(),
                        status_code: Some(503),
                    })
                } else {
                    Ok(t.access_revision.clone())
                };
                (t.stream.clone(), observed)
            })
            .collect()
    }
}

struct SharedLogBuffer {
    buf: Arc<Mutex<Vec<u8>>>,
}

struct SharedLogWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl Write for SharedLogWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedLogBuffer {
    type Writer = SharedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SharedLogWriter {
            buf: Arc::clone(&self.buf),
        }
    }
}

fn global_test_log_buffer() -> &'static Arc<Mutex<Vec<u8>>> {
    static LOG_BUF: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOG_BUF.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let subscriber = build_json_subscriber(
            LogLevel::Debug,
            SharedLogBuffer {
                buf: Arc::clone(&buf),
            },
        );
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    })
}

fn write_temp_sa_token(prefix: &str, jwt: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("token");
    fs::write(&path, format!("{jwt}\n")).unwrap();
    path
}

/// Subject of the controller's projected host service-account token, bound to its client.
const CONTROLLER_SA_SUBJECT: &str = "system:serviceaccount:workspace-system:workspace-controller";

fn make_controller_sa_jwt(key: &TestRsaKeypair, issuer: &str, audience: &str, jti: &str) -> String {
    let now = unix_now_secs();
    key.sign_rs256_jwt(&json!({
        "iss": issuer,
        "sub": CONTROLLER_SA_SUBJECT,
        "aud": audience,
        "jti": format!("ctrl-jti-{jti}"),
        "iat": now,
        "nbf": now,
        "exp": now + 600,
    }))
}

/// Keycloak's `error_description` in a token-endpoint error body.
fn error_description(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["error_description"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Signs a virtual service-account token of the Stream's workload subject with a fresh `jti`.
fn make_workload_sa_jwt(
    key: &TestRsaKeypair,
    stream: &StreamName,
    entry_domain: &str,
    audience: &str,
) -> String {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let now = unix_now_secs();
    let issuer = StreamSaIssuer::for_stream(stream, entry_domain).unwrap();
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    key.sign_rs256_jwt(&json!({
        "iss": issuer.as_str(),
        "sub": STREAM_WORKLOAD_SUBJECT,
        "aud": audience,
        "jti": format!("wkld-jti-{}-{now}-{seq}", stream.as_str()),
        "iat": now,
        "nbf": now,
        "exp": now + 600,
    }))
}

/// A token endpoint that takes workload client assertions: the mock or the live Keycloak.
trait AssertionTarget {
    async fn present(&self, client_id: &str, jwt: &str) -> (u16, String);
}

impl AssertionTarget for MockKeycloakServer {
    async fn present(&self, client_id: &str, jwt: &str) -> (u16, String) {
        self.present_workload_assertion(client_id, jwt).await
    }
}

/// Own-Stream assertions are accepted and each Stream's assertion is refused for the other
/// Stream's client (`W16`).
async fn assert_cross_stream_isolation(
    target: &impl AssertionTarget,
    stream_a_client_id: &str,
    stream_b_client_id: &str,
    mint_a: &dyn Fn() -> String,
    mint_b: &dyn Fn() -> String,
) -> Result<(), String> {
    let (status_a_own, _) = target.present(stream_a_client_id, &mint_a()).await;
    if status_a_own != 200 {
        return Err(format!(
            "Stream A JWT was rejected for own client (HTTP {status_a_own})"
        ));
    }
    let (status_b_own, _) = target.present(stream_b_client_id, &mint_b()).await;
    if status_b_own != 200 {
        return Err(format!(
            "Stream B JWT was rejected for own client (HTTP {status_b_own})"
        ));
    }
    // Keycloak resolves the client from the assertion and refuses a `client_id` naming another.
    let (status_a_as_b, _) = target.present(stream_b_client_id, &mint_a()).await;
    if status_a_as_b != 400 {
        return Err(format!(
            "W16 VIOLATION: Stream A JWT was accepted for Stream B client (HTTP {status_a_as_b})"
        ));
    }
    let (status_b_as_a, _) = target.present(stream_a_client_id, &mint_b()).await;
    if status_b_as_a != 400 {
        return Err(format!(
            "W16 VIOLATION: Stream B JWT was accepted for Stream A client (HTTP {status_b_as_a})"
        ));
    }
    Ok(())
}

// ============================================================================
// Proof 1 & 2: RFC 7523 Auth, Own-Stream Acceptance, Cross-Stream Refusal (W16)
// ============================================================================

#[tokio::test]
async fn rfc7523_auth_own_stream_accepted_and_cross_stream_refused() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-1", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("stream-a-k1", KEY_PAIR_STREAM_A_V1);
    let key_b = TestRsaKeypair::from_prime_offsets("stream-b-k1", KEY_PAIR_STREAM_B_V1);

    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.alpha-inst.example.org";
    let server = MockKeycloakServer::start(
        "alpha-realm",
        "workspace-controller-alpha",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;

    let ctrl_jwt = make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "c-0001");
    let sa_path = write_temp_sa_token("ws6-rfc7523", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("stream-a", &[&key_a]);
    fetcher.set_keys("stream-b", &[&key_b]);

    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        adapter,
    );

    let stream_a = StreamName::parse("stream-a").unwrap();
    let stream_b = StreamName::parse("stream-b").unwrap();

    let out_a = reconciler
        .reconcile_stream(&StreamIdentityTarget::new(
            stream_a.clone(),
            Lifecycle::Active,
        ))
        .await
        .unwrap();
    assert_eq!(out_a.action, ReconcileAction::Created);
    assert_eq!(
        out_a.issuer.as_ref().map(StreamSaIssuer::as_str),
        Some("https://sa.stream-a.streams.alpha-inst.example.org")
    );
    assert_eq!(out_a.key_count, 1);

    let out_b = reconciler
        .reconcile_stream(&StreamIdentityTarget::new(
            stream_b.clone(),
            Lifecycle::Active,
        ))
        .await
        .unwrap();
    assert_eq!(out_b.action, ReconcileAction::Created);

    let aud = server.realm_issuer();
    let mint_a = || make_workload_sa_jwt(&key_a, &stream_a, entry_domain, &aud);
    let mint_b = || make_workload_sa_jwt(&key_b, &stream_b, entry_domain, &aud);

    // Proof 1 & 2: own-Stream accepted, cross-Stream refused.
    assert_cross_stream_isolation(
        &server,
        "stream-stream-a",
        "stream-stream-b",
        &mint_a,
        &mint_b,
    )
    .await
    .unwrap();

    // Forged issuer signed by Stream A's key against Stream B's client is refused.
    let forged_iss_jwt =
        make_workload_sa_jwt(&key_a, &stream_b, entry_domain, &server.realm_issuer());
    assert_eq!(
        server
            .present_workload_assertion("stream-stream-b", &forged_iss_jwt)
            .await
            .0,
        401
    );

    // An assertion may be presented again within its 600 s age, since kubelet hands out the same
    // projected token for 480 s; one issued 400 s ago is still accepted (Keycloak's default is 300 s).
    let now = unix_now_secs();
    let iss_a = StreamSaIssuer::for_stream(&stream_a, entry_domain).unwrap();
    let aud = json!(server.realm_issuer());
    let signed = |iat: u64, exp: u64, aud: Value, sub: &str| {
        key_a.sign_rs256_jwt(&json!({
            "iss": iss_a.as_str(), "sub": sub, "aud": aud,
            "jti": format!("claims-a-{iat}-{exp}"), "iat": iat, "exp": exp,
        }))
    };
    let sub = STREAM_WORKLOAD_SUBJECT;
    for jwt in [mint_a(), signed(now - 400, now + 200, aud.clone(), sub)] {
        for _ in 0..2 {
            let (status, body) = server
                .present_workload_assertion("stream-stream-a", &jwt)
                .await;
            assert_eq!(status, 200, "{body}");
        }
    }

    // Contract claim checks (M2): each refusal hits exactly one cause and Keycloak's reason for it.
    let other_aud = json!("https://wrong-audience.example.org/token");
    let two_aud = json!([server.realm_issuer(), "https://git.example.org"]);
    let refusals = [
        (
            "wrong audience",
            signed(now, now + 600, other_aud, sub),
            400,
            "Invalid token audience",
        ),
        (
            "token endpoint as audience",
            signed(now, now + 600, json!(server.token_endpoint()), sub),
            400,
            "Invalid token audience",
        ),
        (
            "second audience",
            signed(now, now + 600, two_aud, sub),
            400,
            "Multiple audiences not allowed",
        ),
        (
            "issued more than 600 s ago",
            signed(now - 700, now + 100, aud.clone(), sub),
            400,
            "Token was issued too far in the past to be used now",
        ),
        (
            "expired within its age",
            signed(now - 200, now - 10, aud.clone(), sub),
            400,
            "Token is not active",
        ),
        (
            "another subject",
            signed(
                now,
                now + 600,
                aud.clone(),
                "system:serviceaccount:default:other",
            ),
            401,
            "Invalid client or Invalid client credentials",
        ),
        (
            "second audience that is not a string",
            signed(now, now + 600, json!([server.realm_issuer(), 123]), sub),
            400,
            "Multiple audiences not allowed",
        ),
        (
            "nbf that is not an integer",
            key_a.sign_rs256_jwt(&json!({
                "iss": iss_a.as_str(), "sub": sub, "aud": server.realm_issuer(),
                "jti": "claims-a-nbf", "iat": now, "nbf": "invalid", "exp": now + 600,
            })),
            401,
            "Invalid client or Invalid client credentials",
        ),
    ];
    for (case, jwt, status, reason) in refusals {
        let (got, body) = server
            .present_workload_assertion("stream-stream-a", &jwt)
            .await;
        assert_eq!(
            (got, error_description(&body).as_str()),
            (status, reason),
            "{case}"
        );
    }

    let m = server.metrics();
    assert_eq!(m.token_exchanges, 1);
    assert_eq!(m.admin_creates, 4);
    assert_eq!(m.idp_creates, 2);
    assert_eq!(m.admin_updates, 0);
    assert!(!m.saw_client_secret_param);
    assert!(!m.saw_secret_field_in_client_write);

    // The generated secret Keycloak shows for the client does not authenticate it.
    let realm_path = server
        .realm_issuer()
        .replacen(&format!("http://{}", server.addr), "", 1);
    let (status, _) = raw_http_post(
        server.addr,
        &format!("{realm_path}/protocol/openid-connect/token"),
        "application/x-www-form-urlencoded",
        "grant_type=client_credentials&client_id=stream-stream-a&client_secret=kc-server-generated-unused",
    )
    .await;
    assert_eq!(status, 401);

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Proof 3: Planted Fault (Global Issuer Binding) Caught by Cross-Stream Test
// ============================================================================

#[tokio::test]
async fn planted_global_issuer_fault_is_caught_by_cross_stream_isolation_check() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-pf", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("pf-a-k1", KEY_PAIR_STREAM_A_V1);
    let key_b = TestRsaKeypair::from_prime_offsets("pf-b-k1", KEY_PAIR_STREAM_B_V1);

    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.fault-inst.example.org";
    let server = MockKeycloakServer::start(
        "fault-realm",
        "workspace-controller-fault",
        &ctrl_key,
        host_issuer,
        true,
    )
    .await;

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "pf-0001");
    let sa_path = write_temp_sa_token("ws6-planted-fault", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    fetcher.set_keys("beta", &[&key_b]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        adapter,
    );

    let alpha = StreamName::parse("alpha").unwrap();
    let beta = StreamName::parse("beta").unwrap();
    reconciler
        .reconcile_stream(&StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active))
        .await
        .unwrap();
    reconciler
        .reconcile_stream(&StreamIdentityTarget::new(beta.clone(), Lifecycle::Active))
        .await
        .unwrap();

    let aud = server.realm_issuer();
    let mint_a = || make_workload_sa_jwt(&key_a, &alpha, entry_domain, &aud);
    let mint_b = || make_workload_sa_jwt(&key_b, &beta, entry_domain, &aud);

    let err =
        assert_cross_stream_isolation(&server, "stream-alpha", "stream-beta", &mint_a, &mint_b)
            .await
            .unwrap_err();
    assert!(err.contains("W16 VIOLATION"), "unexpected error: {err}");

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

/// A step-down can abort a registration or a removal between its writes; the next pass resumes.
#[tokio::test]
async fn aborted_two_object_writes_resume_on_the_next_pass() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-rs", KEY_PAIR_CONTROLLER);
    let key = TestRsaKeypair::from_prime_offsets("resume-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.resume-inst.example.org";
    let server = MockKeycloakServer::start(
        "resume-realm",
        "workspace-controller-rs",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "rs-0001");
    let sa_path = write_temp_sa_token("ws6-resume", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("resume", &[&key]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        adapter,
    );
    let stream = StreamName::parse("resume").unwrap();
    let reconcile = |lifecycle| {
        let target = StreamIdentityTarget::new(stream.clone(), lifecycle);
        let reconciler = &reconciler;
        async move { reconciler.reconcile_stream(&target).await.unwrap().action }
    };
    let drop_client = || server.state.lock().unwrap().clients.clear();

    // Registration aborted after the identity provider: the next pass creates both clients.
    assert_eq!(reconcile(Lifecycle::Active).await, ReconcileAction::Created);
    drop_client();
    assert_eq!(reconcile(Lifecycle::Active).await, ReconcileAction::Created);
    // Registration aborted after workload client (login client missing): next pass creates login client.
    server
        .state
        .lock()
        .unwrap()
        .clients
        .retain(|_, c| c.get("clientId").and_then(Value::as_str) != Some("stream-resume-login"));
    assert_eq!(reconcile(Lifecycle::Active).await, ReconcileAction::Created);
    assert!(
        server
            .get_client_by_client_id("stream-resume-login")
            .is_some()
    );
    let jwt = make_workload_sa_jwt(&key, &stream, entry_domain, &server.realm_issuer());
    assert_eq!(
        server
            .present_workload_assertion("stream-resume", &jwt)
            .await
            .0,
        200
    );

    // Removal aborted after the client: the next pass removes the identity provider.
    drop_client();
    assert_eq!(
        reconcile(Lifecycle::Detached).await,
        ReconcileAction::Deleted
    );
    assert!(server.state.lock().unwrap().idps.is_empty());
    assert_eq!(
        reconcile(Lifecycle::Detached).await,
        ReconcileAction::AlreadyAbsent
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Proof 4: Key Rotation (Overlap + Retirement) & Idempotent No-op Resync
// ============================================================================

#[tokio::test]
async fn key_rotation_updates_jwks_and_unchanged_resync_is_idempotent_noop() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-rot", KEY_PAIR_CONTROLLER);
    let key_v1 = TestRsaKeypair::from_prime_offsets("rot-kid-v1", KEY_PAIR_STREAM_A_V1);
    let key_v2 = TestRsaKeypair::from_prime_offsets("rot-kid-v2", KEY_PAIR_STREAM_A_V2);

    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.rotate-inst.example.org";
    let server = MockKeycloakServer::start(
        "rotate-realm",
        "workspace-controller-rot",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "rot-001");
    let sa_path = write_temp_sa_token("ws6-rotate", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("gamma", &[&key_v1]);

    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        adapter,
    );
    let gamma = StreamName::parse("gamma").unwrap();
    let target = StreamIdentityTarget::new(gamma.clone(), Lifecycle::Active);

    // 1. Initial registration creates client with v1.
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Created
    );
    let aud = server.realm_issuer();
    let jwt_v1 = || make_workload_sa_jwt(&key_v1, &gamma, entry_domain, &aud);
    let jwt_v2 = || make_workload_sa_jwt(&key_v2, &gamma, entry_domain, &aud);
    assert_eq!(
        server
            .present_workload_assertion("stream-gamma", &jwt_v1())
            .await
            .0,
        200
    );
    assert_eq!(
        server
            .present_workload_assertion("stream-gamma", &jwt_v2())
            .await
            .0,
        401
    );

    // 2. Unchanged resync -> idempotent no-op with ZERO additional admin writes, although every
    // client GET carries Keycloak's generated `secret` (M1)!
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );
    let m = server.metrics();
    assert_eq!((m.admin_creates, m.idp_creates), (2, 1));
    assert_eq!((m.admin_updates, m.idp_updates), (0, 0));
    assert_eq!(
        (m.mapper_creates, m.mapper_updates, m.mapper_deletes),
        (0, 0, 0)
    );

    // 3. Dual-key overlap rotation ([v2, v1]) -> Updated, both v1 and v2 accepted!
    fetcher.set_keys("gamma", &[&key_v2, &key_v1]);
    let overlap_out = reconciler.reconcile_stream(&target).await.unwrap();
    assert_eq!(overlap_out.action, ReconcileAction::Updated);
    assert_eq!(overlap_out.key_count, 2);
    assert_eq!(
        server
            .present_workload_assertion("stream-gamma", &jwt_v1())
            .await
            .0,
        200
    );
    assert_eq!(
        server
            .present_workload_assertion("stream-gamma", &jwt_v2())
            .await
            .0,
        200
    );

    // 4. Reordered same key set ([v1, v2]) -> STILL idempotent Unchanged with zero writes!
    fetcher.set_keys("gamma", &[&key_v1, &key_v2]);
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );
    let m = server.metrics();
    assert_eq!((m.admin_updates, m.idp_updates), (0, 1));

    // 5. Retire v1 ([v2] only) -> Updated; v2 accepted, rotated-out v1 rejected!
    fetcher.set_keys("gamma", &[&key_v2]);
    let retired_out = reconciler.reconcile_stream(&target).await.unwrap();
    assert_eq!(retired_out.action, ReconcileAction::Updated);
    assert_eq!(retired_out.key_count, 1);
    assert_eq!(
        server
            .present_workload_assertion("stream-gamma", &jwt_v2())
            .await
            .0,
        200
    );
    assert_eq!(
        server
            .present_workload_assertion("stream-gamma", &jwt_v1())
            .await
            .0,
        401
    );
    assert!(!server.metrics().saw_secret_field_in_client_write);

    // 6. Drift of a grant flag on the client or of the clock skew on the provider is written back.
    {
        let mut st = server.state.lock().unwrap();
        let client = st
            .clients
            .values_mut()
            .find(|c| c.get("clientId").and_then(Value::as_str) == Some("stream-gamma"))
            .unwrap();
        client.insert("implicitFlowEnabled".to_owned(), Value::Bool(true));
        let idp = st.idps.get_mut("stream-gamma").unwrap();
        idp["config"]["allowedClockSkew"] = Value::String("86400".to_owned());
    }
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Updated
    );
    let client = server.get_client_by_client_id("stream-gamma").unwrap();
    assert_eq!(client["implicitFlowEnabled"], Value::Bool(false));
    assert_eq!(
        server.state.lock().unwrap().idps["stream-gamma"]["config"]["allowedClockSkew"],
        "0"
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Proof 5: Lifecycle (sleeping preserves, detached deletes, wake registers)
// ============================================================================

#[tokio::test]
async fn lifecycle_sleeping_preserves_detached_deletes_and_moved_stream_registers_on_wake() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-lc", KEY_PAIR_CONTROLLER);
    let key_delta = TestRsaKeypair::from_prime_offsets("delta-k1", KEY_PAIR_STREAM_A_V1);
    let key_moved = TestRsaKeypair::from_prime_offsets("moved-k1", KEY_PAIR_STREAM_B_V1);

    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.life-inst.example.org";
    let server = MockKeycloakServer::start(
        "life-realm",
        "workspace-controller-lc",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "lc-0001");
    let sa_path = write_temp_sa_token("ws6-lifecycle", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("delta", &[&key_delta]);
    fetcher.set_keys("moved-stream", &[&key_moved]);

    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        adapter,
    );

    let delta = StreamName::parse("delta").unwrap();
    let delta_issuer = StreamSaIssuer::for_stream(&delta, entry_domain).unwrap();
    let jwt_delta = make_workload_sa_jwt(&key_delta, &delta, entry_domain, &server.realm_issuer());

    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(delta.clone(), Lifecycle::Active))
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert!(
        reconciler
            .adapter()
            .has_stream_client_jwks(&delta, &delta_issuer)
            .await
            .unwrap()
    );
    assert_eq!(
        server
            .present_workload_assertion("stream-delta", &jwt_delta)
            .await
            .0,
        200
    );

    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                delta.clone(),
                Lifecycle::Draining
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );

    // sleeping -> preserves registration intact with ZERO fetcher or admin calls!
    let fetches_before_sleep = fetcher.fetch_count();
    let before = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                delta.clone(),
                Lifecycle::Sleeping
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::PreservedSleeping
    );
    assert_eq!(fetcher.fetch_count(), fetches_before_sleep);
    let after = server.metrics();
    assert_eq!(after.admin_lookups, before.admin_lookups);
    assert_eq!(after.admin_creates, before.admin_creates);
    assert_eq!(after.admin_updates, before.admin_updates);
    assert_eq!(after.admin_deletes, before.admin_deletes);
    assert_eq!(
        (
            after.idp_lookups,
            after.idp_creates,
            after.idp_updates,
            after.idp_deletes
        ),
        (
            before.idp_lookups,
            before.idp_creates,
            before.idp_updates,
            before.idp_deletes
        )
    );
    assert!(
        reconciler
            .adapter()
            .has_stream_client_jwks(&delta, &delta_issuer)
            .await
            .unwrap()
    );
    assert!(
        server
            .get_client_by_client_id("stream-delta-login")
            .is_some()
    );

    // detached -> removes registration cleanly (both workload and login clients + IdP);
    // subsequent assertions fail!
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                delta.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert!(
        !reconciler
            .adapter()
            .has_stream_client_jwks(&delta, &delta_issuer)
            .await
            .unwrap()
    );
    assert!(server.get_client_by_client_id("stream-delta").is_none());
    assert!(
        server
            .get_client_by_client_id("stream-delta-login")
            .is_none()
    );
    let m = server.metrics();
    assert_eq!((m.admin_deletes, m.idp_deletes), (2, 1));
    assert_eq!(
        server
            .present_workload_assertion("stream-delta", &jwt_delta)
            .await
            .0,
        401
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                delta.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::AlreadyAbsent
    );

    // Moved Stream starting in `sleeping`: no-op until first wake -> registers immediately!
    let moved = StreamName::parse("moved-stream").unwrap();
    let moved_issuer = StreamSaIssuer::for_stream(&moved, entry_domain).unwrap();
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                moved.clone(),
                Lifecycle::Sleeping
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::PreservedSleeping
    );
    assert!(
        !reconciler
            .adapter()
            .has_stream_client_jwks(&moved, &moved_issuer)
            .await
            .unwrap()
    );

    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(moved.clone(), Lifecycle::Active))
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    let jwt_moved = make_workload_sa_jwt(&key_moved, &moved, entry_domain, &server.realm_issuer());
    assert_eq!(
        server
            .present_workload_assertion("stream-moved-stream", &jwt_moved)
            .await
            .0,
        200
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Proof 6: Private-Key Guard (Invariant 3) Fail-Closed Before Any Admin Call
// ============================================================================

#[tokio::test]
async fn private_key_material_in_jwks_rejected_fail_closed_before_admin_api_call() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-pk", KEY_PAIR_CONTROLLER);
    let valid_pub = TestRsaKeypair::from_prime_offsets("k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.guard-inst.example.org";
    let server = MockKeycloakServer::start(
        "guard-realm",
        "workspace-controller-guard",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "pk-0001");
    let sa_path = write_temp_sa_token("ws6-priv-guard", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let fetcher = MapJwksFetcher::default();
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        adapter,
    );

    let stream = StreamName::parse("epsilon").unwrap();
    let target = StreamIdentityTarget::new(stream.clone(), Lifecycle::Active);

    for forbidden_field in ["d", "p", "q", "dp", "dq", "qi", "k", "oth"] {
        let mut jwk_val = valid_pub.public_jwk_value();
        jwk_val.as_object_mut().unwrap().insert(
            forbidden_field.to_owned(),
            Value::String("planted-private-key-secret-value-xyz".to_owned()),
        );
        let poisoned = serde_json::to_vec(&json!({ "keys": [jwk_val] })).unwrap();
        fetcher.set_raw_jwks("epsilon", poisoned);
        let err = reconciler.reconcile_stream(&target).await.unwrap_err();
        assert_eq!(
            err.code(),
            "identity-private-key-rejected",
            "field `{forbidden_field}` must be rejected"
        );
        assert!(
            !err.to_string()
                .contains("planted-private-key-secret-value-xyz"),
            "error must never echo private key value"
        );
    }

    fetcher.set_raw_jwks(
        "epsilon",
        br#"{"keys":[{"use":"sig","kty":"oct","kid":"sym1","alg":"HS256","k":"c2VjcmV0"}]}"#
            .to_vec(),
    );
    let oct_err = reconciler.reconcile_stream(&target).await.unwrap_err();
    assert_eq!(oct_err.code(), "identity-private-key-rejected");

    let m = server.metrics();
    assert_eq!(m.token_exchanges, 0);
    assert_eq!(m.admin_lookups, 0);
    assert_eq!(m.admin_creates, 0);
    assert_eq!(m.admin_updates, 0);
    assert_eq!(m.admin_deletes, 0);
    assert_eq!(
        (m.idp_lookups, m.idp_creates, m.idp_updates, m.idp_deletes),
        (0, 0, 0, 0)
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Proof 7: Ownership Guards (H1) & Cross-Installation Realm Isolation (H2)
// ============================================================================

#[tokio::test]
async fn ownership_guards_refuse_unmanaged_clients_and_cross_installation_mutations() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-own", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("own-a-k1", KEY_PAIR_STREAM_A_V1);
    let key_b = TestRsaKeypair::from_prime_offsets("own-b-k1", KEY_PAIR_STREAM_B_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";

    let server = MockKeycloakServer::start(
        "shared-realm",
        "workspace-controller-shared",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;

    // Pre-seed a manually created operator client (`stream-legacy`) with NO ownership markers.
    let mut manual_client = Map::new();
    manual_client.insert("id".to_owned(), Value::String("manual-uuid-1".to_owned()));
    manual_client.insert(
        "clientId".to_owned(),
        Value::String("stream-legacy".to_owned()),
    );
    manual_client.insert("enabled".to_owned(), Value::Bool(true));
    manual_client.insert(
        "clientAuthenticatorType".to_owned(),
        Value::String("client-secret".to_owned()),
    );
    server.insert_preexisting_client("manual-uuid-1", manual_client);

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "own-001");
    let sa_path = write_temp_sa_token("ws6-ownership", &ctrl_jwt);

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("legacy", &[&key_a]);
    fetcher.set_keys("moving", &[&key_a]);

    // Installation A reconciler
    let adapter_a = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let rec_a = IdentityReconciler::new(
        IdentityReconcilerConfig::new("streams.inst-a.example.org").unwrap(),
        fetcher.clone(),
        adapter_a,
    );

    // H1: Unmanaged pre-existing client `stream-legacy` is REFUSED on both upsert and delete!
    let legacy = StreamName::parse("legacy").unwrap();
    let upsert_err = rec_a
        .reconcile_stream(&StreamIdentityTarget::new(
            legacy.clone(),
            Lifecycle::Active,
        ))
        .await
        .unwrap_err();
    assert_eq!(upsert_err.code(), "identity-ownership-conflict");
    let delete_err = rec_a
        .reconcile_stream(&StreamIdentityTarget::new(
            legacy.clone(),
            Lifecycle::Detached,
        ))
        .await
        .unwrap_err();
    assert_eq!(delete_err.code(), "identity-ownership-conflict");
    // Unmanaged client remains completely untouched!
    assert_eq!(
        server
            .get_client_by_client_id("stream-legacy")
            .unwrap()
            .get("clientAuthenticatorType")
            .and_then(Value::as_str),
        Some("client-secret")
    );

    // H2: Two installations sharing the same realm cannot overwrite or delete each other's Stream!
    let moving = StreamName::parse("moving").unwrap();
    assert_eq!(
        rec_a
            .reconcile_stream(&StreamIdentityTarget::new(
                moving.clone(),
                Lifecycle::Active
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );

    let fetcher_b = MapJwksFetcher::default();
    fetcher_b.set_keys("moving", &[&key_b]);
    let adapter_b = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let rec_b = IdentityReconciler::new(
        IdentityReconcilerConfig::new("streams.inst-b.example.org").unwrap(),
        fetcher_b,
        adapter_b,
    );

    // Installation B trying to upsert OR detach `moving` under `inst-b` issuer MUST fail closed!
    assert_eq!(
        rec_b
            .reconcile_stream(&StreamIdentityTarget::new(
                moving.clone(),
                Lifecycle::Active
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        rec_b
            .reconcile_stream(&StreamIdentityTarget::new(
                moving.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );

    // Installation A's workload assertion STILL succeeds untouched!
    let jwt_a = make_workload_sa_jwt(
        &key_a,
        &moving,
        "streams.inst-a.example.org",
        &server.realm_issuer(),
    );
    assert_eq!(
        server
            .present_workload_assertion("stream-moving", &jwt_a)
            .await
            .0,
        200
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Proof 8: Disjoint Vocabularies (W7), SA Token Rotation, Zero Log Leakage
// ============================================================================

#[tokio::test]
async fn disjoint_vocabularies_sa_token_rotation_and_zero_secret_leakage_in_logs() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-w7", KEY_PAIR_CONTROLLER);
    let key_1 = TestRsaKeypair::from_prime_offsets("nw-k1", KEY_PAIR_STREAM_A_V1);
    let key_2 = TestRsaKeypair::from_prime_offsets("sl-k1", KEY_PAIR_STREAM_B_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";

    let server_nw = MockKeycloakServer::start(
        "nordwerk",
        "nw-workspace-controller",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let server_sl = MockKeycloakServer::start(
        "suedlicht",
        "sl-workspace-controller",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;

    let ctrl_jwt_nw =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server_nw.realm_issuer(), "nw-0001");
    let ctrl_jwt_sl_v1 =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server_sl.realm_issuer(), "sl-0001");
    let ctrl_jwt_sl_v2 =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server_sl.realm_issuer(), "sl-0002");

    let sa_nw = write_temp_sa_token("ws6-nw", &ctrl_jwt_nw);
    let sa_sl = write_temp_sa_token("ws6-sl", &ctrl_jwt_sl_v1);

    let adapter_nw = KeycloakIdentityAdapter::new(server_nw.adapter_config(
        sa_nw.clone(),
        StreamClientIdTemplate::parse("stream-{stream}-workload").unwrap(),
    ))
    .unwrap();
    let adapter_sl = KeycloakIdentityAdapter::new(server_sl.adapter_config(
        sa_sl.clone(),
        StreamClientIdTemplate::parse("ws-{stream}-sa").unwrap(),
    ))
    .unwrap();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("lagerplanung", &[&key_1]);
    fetcher.set_keys("harbor-ops", &[&key_2]);

    let rec_nw = IdentityReconciler::new(
        IdentityReconcilerConfig::new("streams.nordwerk.example.org").unwrap(),
        fetcher.clone(),
        adapter_nw,
    );
    let rec_sl = IdentityReconciler::new(
        IdentityReconcilerConfig::new("clusters.suedlicht.example.net").unwrap(),
        fetcher.clone(),
        adapter_sl,
    );

    let log_buf = global_test_log_buffer();
    let log_start = log_buf.lock().unwrap().len();

    let s_nw = StreamName::parse("lagerplanung").unwrap();
    let s_sl = StreamName::parse("harbor-ops").unwrap();

    rec_nw
        .reconcile_stream(&StreamIdentityTarget::new(s_nw.clone(), Lifecycle::Active))
        .await
        .unwrap();
    rec_sl
        .reconcile_stream(&StreamIdentityTarget::new(s_sl.clone(), Lifecycle::Active))
        .await
        .unwrap();

    // Rotate projected SA token on disk and force `401` on next Admin call -> auto re-exchange!
    fs::write(&sa_sl, format!("{ctrl_jwt_sl_v2}\n")).unwrap();
    server_sl.state.lock().unwrap().force_next_admin_401 = true;
    assert_eq!(
        rec_sl
            .reconcile_stream(&StreamIdentityTarget::new(s_sl.clone(), Lifecycle::Active))
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    assert_eq!(server_sl.metrics().token_exchanges, 2);

    let jwt_nw = make_workload_sa_jwt(
        &key_1,
        &s_nw,
        "streams.nordwerk.example.org",
        &server_nw.realm_issuer(),
    );
    let jwt_sl = make_workload_sa_jwt(
        &key_2,
        &s_sl,
        "clusters.suedlicht.example.net",
        &server_sl.realm_issuer(),
    );
    assert_eq!(
        server_nw
            .present_workload_assertion("stream-lagerplanung-workload", &jwt_nw)
            .await
            .0,
        200
    );
    assert_eq!(
        server_sl
            .present_workload_assertion("ws-harbor-ops-sa", &jwt_sl)
            .await
            .0,
        200
    );

    let log_text = {
        let guard = log_buf.lock().unwrap();
        String::from_utf8(guard[log_start..].to_vec()).unwrap()
    };
    let mut saw_reconciled_nw = false;
    let mut saw_reconciled_sl = false;
    for line in log_text.lines() {
        let parsed: Value = serde_json::from_str(line).expect("every log line must be valid JSON");
        if parsed.get("event").and_then(Value::as_str) == Some("identity_jwks_reconciled") {
            assert_eq!(
                parsed.get("task_id").and_then(Value::as_str),
                Some("betrieb")
            );
            if parsed.get("stream").and_then(Value::as_str) == Some("lagerplanung") {
                assert_eq!(
                    parsed.get("issuer").and_then(Value::as_str),
                    Some("https://sa.lagerplanung.streams.nordwerk.example.org")
                );
                saw_reconciled_nw = true;
            }
            if parsed.get("stream").and_then(Value::as_str) == Some("harbor-ops") {
                assert_eq!(
                    parsed.get("issuer").and_then(Value::as_str),
                    Some("https://sa.harbor-ops.clusters.suedlicht.example.net")
                );
                saw_reconciled_sl = true;
            }
        }
    }
    assert!(saw_reconciled_nw && saw_reconciled_sl);

    assert!(!log_text.contains(&ctrl_jwt_nw));
    assert!(!log_text.contains(&ctrl_jwt_sl_v1));
    assert!(!log_text.contains(&ctrl_jwt_sl_v2));
    assert!(!log_text.contains("mock-keycloak-admin-bearer-token-secret-"));

    let debug_str = format!("{:?}", rec_sl.adapter());
    assert!(!debug_str.contains(&ctrl_jwt_sl_v2));
    assert!(!debug_str.contains("mock-keycloak-admin-bearer-token-secret-"));

    let _ = fs::remove_dir_all(sa_nw.parent().unwrap());
    let _ = fs::remove_dir_all(sa_sl.parent().unwrap());
}

// ============================================================================
// Proof 9: Bounded Retry Backoff (H4), Leader-Gated serve.rs & Leadership Loss (M3)
// ============================================================================

#[tokio::test]
async fn bounded_retry_backoff_recovers_waking_stream_and_does_not_retry_invalid_jwks() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-retry", KEY_PAIR_CONTROLLER);
    let key_wake = TestRsaKeypair::from_prime_offsets("wake-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.retry-inst.example.org";

    let server = MockKeycloakServer::start(
        "retry-realm",
        "workspace-controller-retry",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "retry-01");
    let sa_path = write_temp_sa_token("ws6-retry", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();

    let fetcher = MapJwksFetcher::default();
    // `waking` fails twice with transient HTTP 503 before becoming ready!
    fetcher.set_keys("waking", &[&key_wake]);
    fetcher.set_transient_failures("waking", 2);
    // `poisoned` returns private key material (`ErrorClass::Invalid`) — must NOT be retried!
    let mut bad_jwk = key_wake.public_jwk_value();
    bad_jwk
        .as_object_mut()
        .unwrap()
        .insert("d".to_owned(), Value::String("private-secret".to_owned()));
    fetcher.set_raw_jwks(
        "poisoned",
        serde_json::to_vec(&json!({ "keys": [bad_jwk] })).unwrap(),
    );

    let source = StaticStreamSource::default();
    source.set(vec![
        StreamIdentityTarget::new(StreamName::parse("waking").unwrap(), Lifecycle::Active),
        StreamIdentityTarget::new(StreamName::parse("poisoned").unwrap(), Lifecycle::Active),
    ]);

    // Periodic resync is 1 hour, while bounded retry backoff is 25ms..=100ms!
    let rec_cfg = IdentityReconcilerConfig::new(entry_domain)
        .unwrap()
        .with_resync_interval(Duration::from_secs(3_600))
        .unwrap()
        .with_retry_backoff(Duration::from_millis(25), Duration::from_millis(100))
        .unwrap();
    let reconciler = Arc::new(IdentityReconciler::new(rec_cfg, fetcher.clone(), adapter));

    let (_tx, mut rx) = mpsc::channel(4);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let rec_clone = Arc::clone(&reconciler);
    let loop_task = tokio::spawn(async move {
        rec_clone.run_loop(&source, &mut rx, &mut cancel_rx).await;
    });

    // `waking` recovers automatically in < 2 s (far sooner than the 1-hour periodic resync!).
    let recovered = wait_until(Duration::from_secs(3), || {
        server.metrics().admin_creates >= 2
    })
    .await;
    assert!(
        recovered,
        "waking Stream should recover via bounded retry backoff after transient 503s"
    );
    assert_eq!(fetcher.stream_fetch_count("waking"), 3);

    // Wait an extra 150ms and confirm `poisoned` (`Invalid`) was NEVER retried beyond initial pass.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        fetcher.stream_fetch_count("poisoned"),
        1,
        "non-retryable PrivateKeyMaterialRejected must not spin-retry"
    );

    let _ = cancel_tx.send(true);
    loop_task.await.unwrap();
    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[derive(Clone, Default)]
struct TestMemoryLeaseStore {
    inner: Arc<Mutex<(Option<Lease>, u64)>>,
}

impl TestMemoryLeaseStore {
    fn held_by(holder: &str) -> Self {
        let lease = Lease {
            metadata: ObjectMeta {
                name: Some("ws6-lease".to_owned()),
                namespace: Some("ws6-ctrl".to_owned()),
                resource_version: Some("1".to_owned()),
                ..ObjectMeta::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some(holder.to_owned()),
                lease_duration_seconds: Some(15),
                ..LeaseSpec::default()
            }),
        };
        Self {
            inner: Arc::new(Mutex::new((Some(lease), 1))),
        }
    }

    fn set_holder(&self, holder: Option<&str>) {
        let mut guard = self.inner.lock().unwrap();
        let (lease_slot, rev) = &mut *guard;
        if let Some(lease) = lease_slot.as_mut() {
            if let Some(spec) = lease.spec.as_mut() {
                spec.holder_identity = holder.map(str::to_owned);
            }
            *rev += 1;
            lease.metadata.resource_version = Some(rev.to_string());
        }
    }

    fn current_holder(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .0
            .as_ref()
            .and_then(|l| l.spec.as_ref())
            .and_then(|s| s.holder_identity.clone())
    }
}

impl LeaseStore for TestMemoryLeaseStore {
    async fn get_lease(&self, _name: &str) -> Result<Option<Lease>, LeaseStoreError> {
        Ok(self.inner.lock().unwrap().0.clone())
    }

    async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.0.is_some() {
            return Err(LeaseStoreError::Conflict);
        }
        guard.1 += 1;
        let mut created = lease.clone();
        created.metadata.resource_version = Some(guard.1.to_string());
        guard.0 = Some(created.clone());
        Ok(created)
    }

    async fn replace_lease(&self, _name: &str, lease: &Lease) -> Result<Lease, LeaseStoreError> {
        let mut guard = self.inner.lock().unwrap();
        let Some(existing) = guard.0.as_ref() else {
            return Err(LeaseStoreError::Conflict);
        };
        if existing.metadata.resource_version != lease.metadata.resource_version {
            return Err(LeaseStoreError::Conflict);
        }
        guard.1 += 1;
        let mut updated = lease.clone();
        updated.metadata.resource_version = Some(guard.1.to_string());
        guard.0 = Some(updated.clone());
        Ok(updated)
    }
}

#[tokio::test]
async fn leader_gated_serve_starts_rotates_stops_on_leader_loss_and_shuts_down_cleanly() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-srv", KEY_PAIR_CONTROLLER);
    let key_zeta = TestRsaKeypair::from_prime_offsets("zeta-k1", KEY_PAIR_STREAM_A_V1);
    let key_zeta_v2 = TestRsaKeypair::from_prime_offsets("zeta-k2", KEY_PAIR_STREAM_A_V2);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.serve-inst.example.org";

    let server = MockKeycloakServer::start(
        "serve-realm",
        "workspace-controller-srv",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "srv-0001");
    let sa_path = write_temp_sa_token("ws6-serve", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("zeta", &[&key_zeta]);

    let source = Arc::new(StaticStreamSource::default());
    let zeta = StreamName::parse("zeta").unwrap();
    source.set(vec![StreamIdentityTarget::new(
        zeta.clone(),
        Lifecycle::Active,
    )]);

    let rec_cfg = IdentityReconcilerConfig::new(entry_domain)
        .unwrap()
        .with_resync_interval(Duration::from_millis(150))
        .unwrap();
    let reconciler = Arc::new(IdentityReconciler::new(rec_cfg, fetcher.clone(), adapter));
    let (trigger_tx, trigger_rx) = mpsc::channel(16);
    let worker =
        IdentityLeaderWorker::new(Arc::clone(&reconciler), Arc::clone(&source), trigger_rx);

    let lease_store = TestMemoryLeaseStore::held_by("other-replica");
    let cfg = ControllerConfig {
        namespace: DnsLabel::parse("ws6-ctrl", "namespace").unwrap(),
        lease_name: DnsLabel::parse("ws6-lease", "leaseName").unwrap(),
        holder_identity: "this-replica".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 1,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint: None,
        otel_service_name: "ws6-test".to_owned(),
        otel_headers: Redacted::new(Vec::new()),
        installation_name: Some(DnsLabel::parse("serve-inst", "installationName").unwrap()),
        webhook_hmac_secret: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (addr_tx, addr_rx) = oneshot::channel::<SocketAddr>();
    let store_clone = lease_store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_worker(
            cfg,
            store_clone,
            async {
                let _ = shutdown_rx.await;
            },
            Some(addr_tx),
            Some(worker),
        )
        .await
    });

    let _probe_addr = addr_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(fetcher.fetch_count(), 0);
    assert_eq!(server.metrics().admin_creates, 0);

    // Acquire leadership -> registers immediately!
    lease_store.set_holder(None);
    let registered = wait_until(Duration::from_secs(4), || {
        server.metrics().admin_creates >= 2
    })
    .await;
    assert!(
        registered,
        "leader should register zeta after acquiring Lease"
    );

    // Rotate zeta's keys and fire an immediate event-driven trigger!
    fetcher.set_keys("zeta", &[&key_zeta_v2]);
    trigger_tx
        .send(IdentityTrigger::Stream(Box::new(
            StreamIdentityTarget::new(zeta.clone(), Lifecycle::Active).with_access_revision("rv-2"),
        )))
        .await
        .unwrap();
    let rotated = wait_until(Duration::from_secs(3), || server.metrics().idp_updates >= 1).await;
    assert!(rotated, "event trigger should immediately rotate zeta JWKS");

    // Preempt Lease to another holder (leadership loss, M3) -> worker MUST stop immediately!
    lease_store.set_holder(Some("preempting-peer"));
    // Wait for next renewal tick (1 s) to observe leadership loss and cancel the worker.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    let fetches_after_loss = fetcher.fetch_count();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        fetcher.fetch_count(),
        fetches_after_loss,
        "identity reconciler must stop completely after leadership loss"
    );

    // Re-acquire leadership -> resumes cleanly on the same trigger channel!
    lease_store.set_holder(None);
    let resumed = wait_until(Duration::from_secs(3), || {
        fetcher.fetch_count() > fetches_after_loss
    })
    .await;
    assert!(
        resumed,
        "identity reconciler should resume upon re-acquiring leadership"
    );

    // Graceful shutdown stops worker BEFORE releasing Lease.
    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert_eq!(lease_store.current_holder(), None);

    let fetches_after_stop = fetcher.fetch_count();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fetcher.fetch_count(),
        fetches_after_stop,
        "identity reconciler must not run after shutdown"
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn access_secret_or_lifecycle_change_triggers_a_re_read_of_that_stream_only() {
    let zeta = StreamName::parse("zeta").unwrap();
    let eta = StreamName::parse("eta").unwrap();
    let theta = StreamName::parse("theta").unwrap();
    let active = |stream: &StreamName, rev: &str| {
        StreamIdentityTarget::new(stream.clone(), Lifecycle::Active).with_access_revision(rev)
    };
    let source = StaticStreamSource::default();
    source.set(vec![active(&zeta, "rv-1"), active(&eta, "rv-7")]);
    // The seed covers the Streams the initial full pass reconciles: nothing is sent for them.
    let seen = seed_access(&source).await;
    let (trigger_tx, mut trigger_rx) = mpsc::channel(8);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let poller = tokio::spawn({
        let source = source.clone();
        async move {
            send_access_changes(
                &source,
                &trigger_tx,
                Duration::from_millis(20),
                seen,
                &mut cancel_rx,
            )
            .await;
        }
    });
    assert_no_trigger(
        &mut trigger_rx,
        "an unchanged Stream must not be re-read before its resync",
    )
    .await;

    // A failed read is no change: zeta keeps what was seen and nothing is sent.
    source.fail_access_once("zeta");
    assert_no_trigger(
        &mut trigger_rx,
        "a failed read must not look like an absent Secret",
    )
    .await;

    // A new `vc-zeta-access` revision re-reads zeta alone, also when the first read after the
    // change fails.
    source.fail_access_once("zeta");
    source.set(vec![active(&zeta, "rv-2"), active(&eta, "rv-7")]);
    assert_eq!(
        next_trigger(&mut trigger_rx).await,
        Some(IdentityTrigger::Stream(Box::new(active(&zeta, "rv-2"))))
    );

    // A lifecycle change (here detach) is sent at once as well.
    let detached = StreamIdentityTarget::new(eta.clone(), Lifecycle::Detached);
    source.set(vec![active(&zeta, "rv-2"), detached.clone()]);
    assert_eq!(
        next_trigger(&mut trigger_rx).await,
        Some(IdentityTrigger::Stream(Box::new(detached)))
    );

    // A new Stream is sent, a Stream no longer listed is one removal.
    source.set(vec![active(&theta, "rv-1"), active(&zeta, "rv-2")]);
    assert_eq!(
        next_trigger(&mut trigger_rx).await,
        Some(IdentityTrigger::Stream(Box::new(active(&theta, "rv-1"))))
    );
    assert_eq!(
        next_trigger(&mut trigger_rx).await,
        Some(IdentityTrigger::Gone(eta.clone()))
    );
    assert_no_trigger(&mut trigger_rx, "a removal is sent once").await;

    cancel_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), poller)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_gone_stream_drops_its_pending_retries() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-gone", KEY_PAIR_CONTROLLER);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let server = MockKeycloakServer::start(
        "gone-realm",
        "workspace-controller-gone",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "gone-01");
    let sa_path = write_temp_sa_token("ws6-gone", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let fetcher = MapJwksFetcher::default();
    // Unavailable on every attempt, so it is retried until it is gone.
    fetcher.set_transient_failures("leaving", usize::MAX);
    let leaving = StreamName::parse("leaving").unwrap();
    let source = StaticStreamSource::default();
    source.set(vec![StreamIdentityTarget::new(
        leaving.clone(),
        Lifecycle::Active,
    )]);
    let rec_cfg = IdentityReconcilerConfig::new("streams.gone-inst.example.org")
        .unwrap()
        .with_retry_backoff(Duration::from_millis(25), Duration::from_millis(50))
        .unwrap();
    let reconciler = Arc::new(IdentityReconciler::new(rec_cfg, fetcher.clone(), adapter));
    let (tx, mut rx) = mpsc::channel(4);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let loop_task = tokio::spawn({
        let source = source.clone();
        let reconciler = Arc::clone(&reconciler);
        async move { reconciler.run_loop(&source, &mut rx, &mut cancel_rx).await }
    });
    assert!(
        wait_until(Duration::from_secs(3), || fetcher
            .stream_fetch_count("leaving")
            >= 3)
        .await,
        "an unavailable Stream is retried"
    );
    source.set(Vec::new());
    tx.send(IdentityTrigger::Gone(leaving)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_gone = fetcher.stream_fetch_count("leaving");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fetcher.stream_fetch_count("leaving"),
        after_gone,
        "a gone Stream must not be retried"
    );
    let _ = cancel_tx.send(true);
    loop_task.await.unwrap();
    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

async fn assert_no_trigger(rx: &mut mpsc::Receiver<IdentityTrigger>, why: &str) {
    let got = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await;
    assert!(got.is_err(), "{why}: {got:?}");
}

async fn next_trigger(rx: &mut mpsc::Receiver<IdentityTrigger>) -> Option<IdentityTrigger> {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .ok()
        .flatten()
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, pred: F) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    pred()
}

// ============================================================================
// Proof 10: Per-Stream Public PKCE Human Login Client (`stream-<name>-login`, W15, D19)
// ============================================================================

#[tokio::test]
async fn human_login_client_reconciles_pkce_mappers_repairs_drift_and_enforces_d19_and_ownership() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-login", KEY_PAIR_CONTROLLER);
    let key_omega = TestRsaKeypair::from_prime_offsets("omega-k1", KEY_PAIR_STREAM_A_V1);
    let key_other = TestRsaKeypair::from_prime_offsets("other-k1", KEY_PAIR_STREAM_B_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.login-inst.example.org";

    let server = MockKeycloakServer::start(
        "login-realm",
        "workspace-controller-login",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "login-001");
    let sa_path = write_temp_sa_token("ws6-login", &ctrl_jwt);

    let custom_redirects = vec![
        "http://localhost:8000".to_owned(),
        "http://localhost:18000".to_owned(),
        "https://connect.login-inst.example.org/oidc/callback".to_owned(),
    ];
    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.group_claim = "custom_groups".to_owned();
    cfg.login_redirect_uris = custom_redirects.clone();

    let adapter = KeycloakIdentityAdapter::new(cfg).unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("omega", &[&key_omega]);
    fetcher.set_keys("omega-login", &[&key_other]);
    fetcher.set_keys("unmanaged", &[&key_other]);

    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        adapter,
    );

    let omega = StreamName::parse("omega").unwrap();
    let omega_target = StreamIdentityTarget::new(omega.clone(), Lifecycle::Active);
    let omega_issuer = StreamSaIssuer::for_stream(&omega, entry_domain).unwrap();

    // 1. Initial reconciliation creates BOTH `stream-omega` (confidential federated-jwt) and
    //    `stream-omega-login` (public PKCE S256 human login client with all 3 D19/W15 mappers).
    assert_eq!(
        reconciler
            .reconcile_stream(&omega_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    let workload = server.get_client_by_client_id("stream-omega").unwrap();
    assert_eq!(workload["publicClient"], Value::Bool(false));
    assert_eq!(workload["standardFlowEnabled"], Value::Bool(false));
    assert_eq!(workload["clientAuthenticatorType"], "federated-jwt");
    assert!(workload["attributes"][ATTR_WORKSPACE_CLIENT_ROLE].is_null());

    let login = server
        .get_client_by_client_id("stream-omega-login")
        .expect("human login client must be created alongside workload client");
    assert_eq!(login["protocol"], "openid-connect");
    assert_eq!(login["enabled"], Value::Bool(true));
    assert_eq!(login["publicClient"], Value::Bool(true));
    assert_eq!(login["standardFlowEnabled"], Value::Bool(true));
    assert_eq!(login["implicitFlowEnabled"], Value::Bool(false));
    assert_eq!(login["directAccessGrantsEnabled"], Value::Bool(false));
    assert_eq!(login["serviceAccountsEnabled"], Value::Bool(false));
    assert_eq!(login["bearerOnly"], Value::Bool(false));
    assert_eq!(login["consentRequired"], Value::Bool(false));
    assert_eq!(login["fullScopeAllowed"], Value::Bool(false));
    assert_eq!(login["webOrigins"], json!([]));
    assert_eq!(login["redirectUris"], json!(custom_redirects));
    assert_eq!(
        login["defaultClientScopes"],
        json!([LOGIN_DEFAULT_CLIENT_SCOPE])
    );
    assert_eq!(login["optionalClientScopes"], json!([]));
    assert_eq!(
        login["attributes"]["oauth2.device.authorization.grant.enabled"],
        "false"
    );
    assert_eq!(login["attributes"]["oidc.ciba.grant.enabled"], "false");
    assert_eq!(
        login["attributes"]["standard.token.exchange.enabled"],
        "false"
    );
    assert_eq!(
        login["attributes"][ATTR_PKCE_CODE_CHALLENGE_METHOD],
        LOGIN_PKCE_METHOD
    );
    assert_eq!(
        login["attributes"][ATTR_ACCESS_TOKEN_LIFESPAN],
        LOGIN_ACCESS_TOKEN_LIFESPAN_SECS
    );
    assert_eq!(
        login["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_HUMAN_LOGIN
    );
    assert_eq!(
        login["attributes"]["workspace.managed-by"],
        "workspace-controller"
    );
    assert_eq!(login["attributes"]["workspace.stream"], "omega");
    assert_eq!(
        login["attributes"]["workspace.issuer"],
        omega_issuer.as_str()
    );

    let find_mapper = |client: &Map<String, Value>, name: &str| -> Map<String, Value> {
        client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|m| {
                let obj = m.as_object()?;
                (obj.get("name").and_then(Value::as_str) == Some(name)).then(|| obj.clone())
            })
            .expect("expected protocol mapper")
    };
    assert_eq!(login["protocolMappers"].as_array().unwrap().len(), 3);
    let m_aud = find_mapper(&login, MAPPER_STREAM_AUDIENCE);
    assert_eq!(m_aud["protocol"], "openid-connect");
    assert_eq!(m_aud["protocolMapper"], "oidc-audience-mapper");
    assert_eq!(m_aud["config"]["included.custom.audience"], "stream-omega");
    assert_eq!(m_aud["config"]["id.token.claim"], "true");
    assert_eq!(m_aud["config"]["access.token.claim"], "true");
    assert_eq!(m_aud["config"]["lightweight.claim"], "false");
    assert!(m_aud["config"]["included.client.audience"].is_null());

    let m_groups = find_mapper(&login, MAPPER_STREAM_GROUPS);
    assert_eq!(m_groups["protocolMapper"], "oidc-group-membership-mapper");
    assert_eq!(m_groups["config"]["claim.name"], "custom_groups");
    assert_eq!(m_groups["config"]["full.path"], "true");
    assert_eq!(m_groups["config"]["id.token.claim"], "true");
    assert_eq!(m_groups["config"]["access.token.claim"], "true");
    assert_eq!(m_groups["config"]["userinfo.token.claim"], "true");

    let m_human = find_mapper(&login, MAPPER_STREAM_HUMAN);
    assert_eq!(m_human["protocolMapper"], "oidc-hardcoded-claim-mapper");
    assert_eq!(m_human["config"]["claim.name"], "human");
    assert_eq!(m_human["config"]["claim.value"], "true");
    assert_eq!(m_human["config"]["jsonType.label"], "boolean");
    assert_eq!(m_human["config"]["id.token.claim"], "true");
    assert_eq!(m_human["config"]["access.token.claim"], "true");
    assert_eq!(m_human["config"]["userinfo.token.claim"], "true");

    // Login client cannot authenticate as a workload via federated-jwt client assertion.
    let omega_jwt = make_workload_sa_jwt(&key_omega, &omega, entry_domain, &server.realm_issuer());
    assert_eq!(
        server
            .present_workload_assertion("stream-omega-login", &omega_jwt)
            .await
            .0,
        400
    );

    // 2. Idempotence: reversed redirectUris order + benign extra mapper config keys +
    //    `omit_mappers_in_client_list = true` (forcing sub-resource GET) -> Unchanged, zero writes!
    server.mutate_client_by_client_id("stream-omega-login", |c| {
        c.insert(
            "redirectUris".to_owned(),
            json!([
                "https://connect.login-inst.example.org/oidc/callback",
                "http://localhost:18000",
                "http://localhost:8000",
            ]),
        );
        if let Some(Value::Array(mappers)) = c.get_mut("protocolMappers") {
            for m in mappers.iter_mut() {
                m["config"]["introspection.token.claim"] = Value::String("true".to_owned());
            }
        }
    });
    server.state.lock().unwrap().omit_mappers_in_client_list = true;
    let before = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&omega_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    let after = server.metrics();
    assert_eq!(
        (
            after.admin_updates,
            after.mapper_creates,
            after.mapper_updates,
            after.mapper_deletes
        ),
        (
            before.admin_updates,
            before.mapper_creates,
            before.mapper_updates,
            before.mapper_deletes
        )
    );
    server.state.lock().unwrap().omit_mappers_in_client_list = false;

    // 3. Drift repair on client-level security fields (PKCE, fullScopeAllowed, webOrigins,
    //    access.token.lifespan, redirectUris, forbidden OAuth grants, adminUrl, and D19 client
    //    scopes) restores every setting strictly.
    server.mutate_client_by_client_id("stream-omega-login", |c| {
        c.insert("fullScopeAllowed".to_owned(), Value::Bool(true));
        c.insert("webOrigins".to_owned(), json!(["*"]));
        c.insert(
            "adminUrl".to_owned(),
            Value::String("https://evil.example.org/admin".to_owned()),
        );
        c.insert(
            "redirectUris".to_owned(),
            json!(["https://evil.example.org/cb"]),
        );
        c.insert(
            "defaultClientScopes".to_owned(),
            json!(["roles", "realm-kernel-scope"]),
        );
        c.insert("optionalClientScopes".to_owned(), json!(["kc-admin-api"]));
        c["attributes"][ATTR_PKCE_CODE_CHALLENGE_METHOD] = Value::String("plain".to_owned());
        c["attributes"][ATTR_ACCESS_TOKEN_LIFESPAN] = Value::String("86400".to_owned());
        c["attributes"]["oauth2.device.authorization.grant.enabled"] =
            Value::String("true".to_owned());
        c["attributes"]["oidc.ciba.grant.enabled"] = Value::String("true".to_owned());
        c["attributes"]["standard.token.exchange.enabled"] = Value::String("true".to_owned());
    });
    let m_before_scope_repair = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&omega_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    let m_after_scope_repair = server.metrics();
    assert!(m_after_scope_repair.scope_adds > m_before_scope_repair.scope_adds);
    assert!(m_after_scope_repair.scope_deletes >= m_before_scope_repair.scope_deletes + 3);
    let repaired = server
        .get_client_by_client_id("stream-omega-login")
        .unwrap();
    assert_eq!(repaired["fullScopeAllowed"], Value::Bool(false));
    assert_eq!(repaired["webOrigins"], json!([]));
    assert_eq!(repaired["adminUrl"], "");
    assert_eq!(repaired["redirectUris"], json!(custom_redirects));
    assert_eq!(
        repaired["defaultClientScopes"],
        json!([LOGIN_DEFAULT_CLIENT_SCOPE])
    );
    assert_eq!(repaired["optionalClientScopes"], json!([]));
    assert_eq!(
        repaired["attributes"][ATTR_PKCE_CODE_CHALLENGE_METHOD],
        LOGIN_PKCE_METHOD
    );
    assert_eq!(
        repaired["attributes"][ATTR_ACCESS_TOKEN_LIFESPAN],
        LOGIN_ACCESS_TOKEN_LIFESPAN_SECS
    );
    assert_eq!(
        repaired["attributes"]["oauth2.device.authorization.grant.enabled"],
        "false"
    );
    assert_eq!(repaired["attributes"]["oidc.ciba.grant.enabled"], "false");
    assert_eq!(
        repaired["attributes"]["standard.token.exchange.enabled"],
        "false"
    );

    // 4. Drift repair on protocol mappers (via `/clients/{id}/protocol-mappers/models`, proving
    //    repair works even though `PUT /clients/{id}` ignores `protocolMappers`):
    //    - tamper `stream-audience` to a kernel audience + disable `id.token.claim` + inject
    //      `included.client.audience`
    //    - delete `stream-groups`
    //    - corrupt `stream-human` `protocolMapper` type
    //    - inject a rogue D19-violating `extra-kernel-aud` mapper
    server.mutate_client_by_client_id("stream-omega-login", |c| {
        let mappers = c["protocolMappers"].as_array_mut().unwrap();
        mappers.retain(|m| m["name"] != MAPPER_STREAM_GROUPS);
        for m in mappers.iter_mut() {
            if m["name"] == MAPPER_STREAM_AUDIENCE {
                m["config"]["included.custom.audience"] = Value::String("kernel-api".to_owned());
                m["config"]["id.token.claim"] = Value::String("false".to_owned());
                m["config"]["included.client.audience"] = Value::String("stream-other".to_owned());
            }
            if m["name"] == MAPPER_STREAM_HUMAN {
                m["protocolMapper"] = Value::String("oidc-usersessionmodel-note-mapper".to_owned());
            }
        }
        mappers.push(json!({
            "id": "kc-mapper-rogue",
            "name": "extra-kernel-aud",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "consentRequired": false,
            "config": {
                "included.custom.audience": "kernel-api",
                "id.token.claim": "true",
                "access.token.claim": "true",
            }
        }));
    });
    let m_before_repair = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&omega_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    let m_after_repair = server.metrics();
    assert!(m_after_repair.mapper_updates > m_before_repair.mapper_updates);
    assert!(m_after_repair.mapper_creates >= m_before_repair.mapper_creates + 2);
    assert!(m_after_repair.mapper_deletes >= m_before_repair.mapper_deletes + 2);

    let repaired = server
        .get_client_by_client_id("stream-omega-login")
        .unwrap();
    assert_eq!(repaired["protocolMappers"].as_array().unwrap().len(), 3);
    let m_aud = find_mapper(&repaired, MAPPER_STREAM_AUDIENCE);
    assert_eq!(m_aud["config"]["included.custom.audience"], "stream-omega");
    assert_eq!(m_aud["config"]["id.token.claim"], "true");
    assert!(m_aud["config"]["included.client.audience"].is_null());
    let m_groups = find_mapper(&repaired, MAPPER_STREAM_GROUPS);
    assert_eq!(m_groups["config"]["claim.name"], "custom_groups");
    let m_human = find_mapper(&repaired, MAPPER_STREAM_HUMAN);
    assert_eq!(m_human["protocolMapper"], "oidc-hardcoded-claim-mapper");
    assert_eq!(
        reconciler
            .reconcile_stream(&omega_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );

    // 5. Ownership conflict: unmanaged pre-existing `stream-unmanaged-login` fails closed on both
    //    upsert and delete with ZERO writes and ZERO leaked IdP/workload client!
    let mut manual_login = Map::new();
    manual_login.insert(
        "id".to_owned(),
        Value::String("manual-login-uuid".to_owned()),
    );
    manual_login.insert(
        "clientId".to_owned(),
        Value::String("stream-unmanaged-login".to_owned()),
    );
    manual_login.insert("publicClient".to_owned(), Value::Bool(true));
    server.insert_preexisting_client("manual-login-uuid", manual_login);
    let unmanaged = StreamName::parse("unmanaged").unwrap();
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                unmanaged.clone(),
                Lifecycle::Active
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                unmanaged.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert!(server.get_client_by_client_id("stream-unmanaged").is_none());
    assert!(
        server
            .get_client_by_client_id("stream-unmanaged-login")
            .is_some()
    );

    // 6. Stream-name collision protection: a Stream named `omega-login` whose workload client ID
    //    would collide with `omega`'s `stream-omega-login` fails closed with OwnershipConflict!
    let colliding = StreamName::parse("omega-login").unwrap();
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                colliding.clone(),
                Lifecycle::Active
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(colliding, Lifecycle::Detached))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    // `stream-omega-login` remains intact and owned by `omega`.
    assert_eq!(
        server
            .get_client_by_client_id("stream-omega-login")
            .unwrap()["attributes"]["workspace.stream"],
        "omega"
    );

    // 7. Partial-delete probe: if workload client and IdP were already removed leaving only
    //    `stream-omega-login`, `has_stream_client_jwks` still reports `true` and detaching deletes
    //    the lingering login client cleanly!
    {
        let mut st = server.state.lock().unwrap();
        st.idps.remove("stream-omega");
        st.clients
            .retain(|_, c| c.get("clientId").and_then(Value::as_str) != Some("stream-omega"));
    }
    assert!(
        reconciler
            .adapter()
            .has_stream_client_jwks(&omega, &omega_issuer)
            .await
            .unwrap()
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                omega.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert!(
        !reconciler
            .adapter()
            .has_stream_client_jwks(&omega, &omega_issuer)
            .await
            .unwrap()
    );
    assert!(
        server
            .get_client_by_client_id("stream-omega-login")
            .is_none()
    );

    // 8. Default configuration uses `groups` claim and loopback redirect URIs.
    let default_adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let default_rec = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        default_adapter,
    );
    assert_eq!(
        default_rec
            .reconcile_stream(&omega_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    let default_login = server
        .get_client_by_client_id("stream-omega-login")
        .unwrap();
    assert_eq!(
        default_login["redirectUris"],
        json!(DEFAULT_LOGIN_REDIRECT_URIS)
    );
    assert_eq!(
        find_mapper(&default_login, MAPPER_STREAM_GROUPS)["config"]["claim.name"],
        DEFAULT_GROUP_CLAIM
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn reconciles_kernel_token_exchange_client_repairs_drift_enforces_d19_and_removes_on_transition_or_detach()
 {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-w5", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("w5-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let key_b = TestRsaKeypair::from_prime_offsets("w5-beta-k1", KEY_PAIR_STREAM_B_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.nordwerk.example.org";
    let kernel_audience = "nordwerk-kernel-api";

    let server = MockKeycloakServer::start(
        "nordwerk-w5",
        "workspace-controller-w5",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "w5-0001");
    let sa_path = write_temp_sa_token("ws6-w5-exchange", &ctrl_jwt);

    let alpha = StreamName::parse("alpha").unwrap();
    let beta = StreamName::parse("beta").unwrap();
    let alpha_kernel_sibling = StreamName::parse("alpha-kernel").unwrap();
    let alpha_issuer = StreamSaIssuer::for_stream(&alpha, entry_domain).unwrap();
    let beta_issuer = StreamSaIssuer::for_stream(&beta, entry_domain).unwrap();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    fetcher.set_keys("beta", &[&key_b]);
    fetcher.set_keys("alpha-kernel", &[&key_b]);
    fetcher.set_keys("unmanaged", &[&key_a]);
    fetcher.set_keys("foreign", &[&key_a]);

    let find_mapper = |client: &Map<String, Value>, name: &str| -> Value {
        client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing mapper {name}"))
    };
    let make_stream_assertion = |key: &TestRsaKeypair, stream: &StreamName, sub: &str| -> String {
        let issuer = StreamSaIssuer::for_stream(stream, entry_domain).unwrap();
        let now = unix_now_secs();
        key.sign_rs256_jwt(&json!({
            "iss": issuer.as_str(),
            "sub": sub,
            "aud": server.realm_issuer(),
            "jti": format!("w5-{}-{now}", stream.as_str()),
            "iat": now,
            "nbf": now,
            "exp": now + 600,
        }))
    };

    // 1. Standalone mode (`kernel_audience: None`): NEVER creates `stream-<name>-kernel` even if
    //    `uses_kernel: true` is passed, AND sibling Streams `alpha` and `alpha-kernel` coexist
    //    cleanly with zero false ownership conflict!
    let standalone_adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let standalone_rec = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        standalone_adapter,
    );
    assert_eq!(
        standalone_rec
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha_kernel_sibling.clone(),
                Lifecycle::Active
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert_eq!(
        standalone_rec
            .reconcile_stream(
                &StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active).with_uses_kernel(true)
            )
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    // `stream-alpha-kernel` remains the sibling Stream's workload client (no `kernel-token-exchange`).
    assert_eq!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .unwrap()["attributes"]["workspace.stream"],
        "alpha-kernel"
    );
    // Detaching `alpha` in standalone mode MUST NOT touch sibling `alpha-kernel`!
    assert_eq!(
        standalone_rec
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .is_some()
    );
    // Clean up sibling before kernel-enabled tests.
    assert_eq!(
        standalone_rec
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha_kernel_sibling.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .is_none()
    );

    // 2. Kernel-enabled mode (`kernel_audience: Some("nordwerk-kernel-api")`):
    //    - `usesKernel: false` Stream (`beta`) NEVER gets `stream-beta-kernel`.
    //    - `usesKernel: true` Stream (`alpha`) gets `stream-alpha`, `stream-alpha-login`, AND
    //      `stream-alpha-kernel`!
    let mut kern_cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    kern_cfg.kernel_audience = Some(kernel_audience.to_owned());
    let kern_adapter = KeycloakIdentityAdapter::new(kern_cfg).unwrap();
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        kern_adapter,
    );

    let beta_non_kernel = StreamIdentityTarget::new(beta.clone(), Lifecycle::Active);
    assert_eq!(
        reconciler
            .reconcile_stream(&beta_non_kernel)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert!(server.get_client_by_client_id("stream-beta").is_some());
    assert!(
        server
            .get_client_by_client_id("stream-beta-login")
            .is_some()
    );
    assert!(
        server
            .get_client_by_client_id("stream-beta-kernel")
            .is_none(),
        "usesKernel: false Stream must never create stream-<name>-kernel"
    );

    let alpha_kernel_target =
        StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active).with_uses_kernel(true);
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    // Idempotent second pass with zero writes.
    let m_before = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    let m_after = server.metrics();
    assert_eq!(m_after.admin_updates, m_before.admin_updates);
    assert_eq!(m_after.mapper_updates, m_before.mapper_updates);
    assert_eq!(m_after.scope_adds, m_before.scope_adds);
    assert!(!m_after.saw_secret_field_in_client_write);

    // 3. Assert exact configuration of `stream-alpha-kernel` AND strict D19 isolation of
    //    `stream-alpha-login`!
    let ke_client = server
        .get_client_by_client_id("stream-alpha-kernel")
        .expect("stream-alpha-kernel must exist");
    assert_eq!(ke_client["enabled"], Value::Bool(true));
    assert_eq!(ke_client["publicClient"], Value::Bool(false));
    assert_eq!(ke_client["serviceAccountsEnabled"], Value::Bool(false));
    assert_eq!(ke_client["standardFlowEnabled"], Value::Bool(false));
    assert_eq!(ke_client["implicitFlowEnabled"], Value::Bool(false));
    assert_eq!(ke_client["directAccessGrantsEnabled"], Value::Bool(false));
    assert_eq!(ke_client["bearerOnly"], Value::Bool(false));
    assert_eq!(ke_client["consentRequired"], Value::Bool(false));
    assert_eq!(ke_client["fullScopeAllowed"], Value::Bool(false));
    assert_eq!(ke_client["clientAuthenticatorType"], "federated-jwt");
    assert_eq!(ke_client["redirectUris"], json!([]));
    assert_eq!(ke_client["webOrigins"], json!([]));
    assert_eq!(
        ke_client["defaultClientScopes"],
        json!([LOGIN_DEFAULT_CLIENT_SCOPE])
    );
    assert_eq!(ke_client["optionalClientScopes"], json!([]));
    assert_eq!(
        ke_client["attributes"]["jwt.credential.issuer"],
        "stream-alpha"
    );
    assert_eq!(
        ke_client["attributes"]["jwt.credential.sub"],
        STREAM_KERNEL_EXCHANGE_SUBJECT
    );
    assert_eq!(
        ke_client["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED],
        "true"
    );
    assert_eq!(
        ke_client["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED],
        "NO"
    );
    assert_eq!(
        ke_client["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT],
        "false"
    );
    assert_eq!(ke_client["attributes"][ATTR_USE_REFRESH_TOKENS], "false");
    assert_eq!(
        ke_client["attributes"][ATTR_ACCESS_TOKEN_LIFESPAN],
        KERNEL_EXCHANGE_ACCESS_TOKEN_LIFESPAN_SECS
    );
    assert_eq!(
        ke_client["attributes"]["oauth2.device.authorization.grant.enabled"],
        "false"
    );
    assert_eq!(ke_client["attributes"]["oidc.ciba.grant.enabled"], "false");
    assert_eq!(
        ke_client["attributes"]["oauth2.jwt.authorization.grant.enabled"],
        "false"
    );
    assert_eq!(
        ke_client["attributes"][ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN],
        "false"
    );
    assert_eq!(
        ke_client["authorizationServicesEnabled"],
        Value::Bool(false)
    );
    assert_eq!(
        ke_client["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_KERNEL_EXCHANGE
    );
    assert_eq!(ke_client["attributes"]["workspace.stream"], "alpha");
    assert_eq!(
        ke_client["attributes"]["workspace.issuer"],
        alpha_issuer.as_str()
    );
    assert_eq!(ke_client["protocolMappers"].as_array().unwrap().len(), 3);
    let m_kaud = find_mapper(&ke_client, MAPPER_KERNEL_AUDIENCE);
    assert_eq!(m_kaud["protocolMapper"], "oidc-audience-mapper");
    assert_eq!(
        m_kaud["config"]["included.custom.audience"],
        kernel_audience
    );
    assert_eq!(m_kaud["config"]["access.token.claim"], "true");
    assert_eq!(m_kaud["config"]["id.token.claim"], "false");
    assert!(m_kaud["config"]["included.client.audience"].is_null());
    let m_kroles = find_mapper(&ke_client, MAPPER_KERNEL_ROLES);
    assert_eq!(m_kroles["protocolMapper"], "oidc-group-membership-mapper");
    assert_eq!(m_kroles["config"]["claim.name"], "roles");
    assert_eq!(m_kroles["config"]["full.path"], "true");
    assert_eq!(m_kroles["config"]["access.token.claim"], "true");
    let m_khuman = find_mapper(&ke_client, MAPPER_KERNEL_HUMAN);
    assert_eq!(m_khuman["protocolMapper"], "oidc-hardcoded-claim-mapper");
    assert_eq!(m_khuman["config"]["claim.name"], "human");
    assert_eq!(m_khuman["config"]["claim.value"], "true");
    assert_eq!(m_khuman["config"]["jsonType.label"], "boolean");
    assert_eq!(m_khuman["config"]["access.token.claim"], "true");
    assert!(
        ke_client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["name"] != MAPPER_KERNEL_CHANNEL),
        "unisolated Stream must NOT stamp nexus_channel on stream-alpha-kernel"
    );

    // D19 ISOLATION INVARIANT on `stream-alpha-login`: carries NEITHER `roles` NOR
    // `<core.kernelAudience>`, and keeps `standard.token.exchange.enabled == "false"`!
    let login_client = server
        .get_client_by_client_id("stream-alpha-login")
        .expect("stream-alpha-login must exist");
    assert_eq!(
        login_client["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED],
        "false"
    );
    assert_eq!(
        login_client["defaultClientScopes"],
        json!([LOGIN_DEFAULT_CLIENT_SCOPE])
    );
    assert_eq!(login_client["optionalClientScopes"], json!([]));
    assert_eq!(login_client["protocolMappers"].as_array().unwrap().len(), 3);
    let login_aud = find_mapper(&login_client, MAPPER_STREAM_AUDIENCE);
    assert_eq!(
        login_aud["config"]["included.custom.audience"],
        "stream-alpha"
    );
    assert_ne!(
        login_aud["config"]["included.custom.audience"],
        kernel_audience
    );
    assert!(
        login_client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["config"]["claim.name"] != "roles"
                && m["config"]["included.custom.audience"] != kernel_audience),
        "D19: stream-alpha-login must never carry roles claim or kernelAudience"
    );

    // 4. End-to-end cryptographic RS256 exchange proofs (mirroring real Keycloak 26.8.2):
    //    4a. `stream-alpha` workload assertion STILL succeeds (`200 OK`) alongside
    //        `stream-alpha-kernel` (zero `Multiple clients matches attributes` collision!).
    let wl_jwt = make_stream_assertion(&key_a, &alpha, STREAM_WORKLOAD_SUBJECT);
    let (status, body) = server
        .present_workload_assertion("stream-alpha", &wl_jwt)
        .await;
    assert_eq!(status, 200, "workload client must stay unaffected: {body}");

    //    4b. `grant_type=client_credentials` against `stream-alpha-kernel` is REFUSED `401`
    //        because `serviceAccountsEnabled: false`!
    let ke_jwt = make_stream_assertion(&key_a, &alpha, STREAM_KERNEL_EXCHANGE_SUBJECT);
    let (status, body) = server
        .present_workload_assertion("stream-alpha-kernel", &ke_jwt)
        .await;
    assert_eq!(
        status, 401,
        "stream-alpha-kernel must refuse client_credentials (no forging human:true): {body}"
    );

    //    4c. `grant_type=token-exchange` against `stream-alpha` workload client is REFUSED `400`.
    let human_subject_token = server.mint_realm_human_token(
        "acct-human-001",
        "alpha-bff-web",
        &["stream-alpha-kernel"],
        &["/nordwerk/alpha/pruefer", "/nordwerk/alpha/betreiber"],
        90, // shorter than 300s lifespan to prove expiration capping!
    );
    let (status, body) = server
        .present_token_exchange(
            "stream-alpha",
            &wl_jwt,
            &human_subject_token,
            Some(kernel_audience),
            None,
        )
        .await;
    assert_eq!(
        status, 400,
        "workload client stream-alpha must refuse RFC 8693 token exchange: {body}"
    );

    //    4d. Valid RFC 8693 exchange on `stream-alpha-kernel`:
    //        - Without an enabled `<core.kernelAudience>` realm client, omitting `audience` STILL
    //          succeeds via `kernel-audience`, whereas passing `audience=<core.kernelAudience>`
    //          fails `400 Audience not found` (matching Keycloak 26.8.2 `getTargetAudienceClients`).
    //        - Once the installation's `bearerOnly: true` target client `<core.kernelAudience>`
    //          exists and is enabled, BOTH omitted `audience` AND `audience=<core.kernelAudience>`
    //          succeed, yielding RS256 access tokens matching `nexus_v2` `edge.rs` (`aud`,
    //          unchanged `sub`, JSON bool `human: true`, `roles`, capped `exp <= subject_token.exp`)!
    let (status_no_target_client, _) = server
        .present_token_exchange(
            "stream-alpha-kernel",
            &ke_jwt,
            &human_subject_token,
            Some(kernel_audience),
            None,
        )
        .await;
    assert_eq!(
        status_no_target_client, 400,
        "Keycloak 26.8.2 requires an enabled realm client for explicit audience=<kernelAudience>"
    );
    // Register enabled bearerOnly realm client `<core.kernelAudience>` plus another enabled client
    // `other-service-aud` (to prove `checkRequestedAudiences` refuses wrong target audiences too).
    for (uuid, cid) in [
        ("kc-target-kernel-aud", kernel_audience),
        ("kc-target-other-aud", "other-service-aud"),
    ] {
        let mut target_obj = Map::new();
        target_obj.insert("id".to_owned(), Value::String(uuid.to_owned()));
        target_obj.insert("clientId".to_owned(), Value::String(cid.to_owned()));
        target_obj.insert("enabled".to_owned(), Value::Bool(true));
        target_obj.insert("publicClient".to_owned(), Value::Bool(false));
        target_obj.insert("bearerOnly".to_owned(), Value::Bool(true));
        server.insert_preexisting_client(uuid, target_obj);
    }
    let sub_claims = decode_jwt_part(&human_subject_token, 1).unwrap();
    let sub_exp = sub_claims["exp"].as_u64().unwrap();
    for requested_aud in [None, Some(kernel_audience)] {
        let (status, body) = server
            .present_token_exchange(
                "stream-alpha-kernel",
                &ke_jwt,
                &human_subject_token,
                requested_aud,
                None,
            )
            .await;
        assert_eq!(
            status, 200,
            "token exchange (aud={requested_aud:?}): {body}"
        );
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["issued_token_type"], RFC8693_ACCESS_TOKEN_TYPE);
        let exchanged_claims = server.verify_realm_token(parsed["access_token"].as_str().unwrap());
        assert_eq!(exchanged_claims["iss"], server.realm_issuer());
        assert_eq!(exchanged_claims["aud"], kernel_audience);
        assert_eq!(exchanged_claims["sub"], "acct-human-001");
        assert_eq!(exchanged_claims["human"], Value::Bool(true));
        assert_eq!(
            exchanged_claims["roles"],
            json!(["/nordwerk/alpha/pruefer", "/nordwerk/alpha/betreiber"])
        );
        let exchanged_exp = exchanged_claims["exp"].as_u64().unwrap();
        assert!(
            exchanged_exp <= sub_exp,
            "exchanged exp ({exchanged_exp}) must not outlive subject_token exp ({sub_exp})"
        );
    }

    //    4e. Negative exchange guards:
    //        - wrong `audience` -> `400`
    //        - `requested_token_type=refresh_token` -> `400`
    //        - `stream-alpha-login` token (`aud: stream-alpha`) -> `403` (D19!)
    //        - cross-Stream assertion (`beta` asserting as `stream-alpha-kernel`) -> `401`
    let (status, _) = server
        .present_token_exchange(
            "stream-alpha-kernel",
            &ke_jwt,
            &human_subject_token,
            Some("other-service-aud"),
            None,
        )
        .await;
    assert_eq!(status, 400);
    let (status, _) = server
        .present_token_exchange(
            "stream-alpha-kernel",
            &ke_jwt,
            &human_subject_token,
            Some(kernel_audience),
            Some("urn:ietf:params:oauth:token-type:refresh_token"),
        )
        .await;
    assert_eq!(status, 400);
    let virtual_api_login_token = server.mint_realm_human_token(
        "acct-human-001",
        "stream-alpha-login",
        &["stream-alpha"],
        &["/nordwerk/alpha/pruefer"],
        900,
    );
    let (status, body) = server
        .present_token_exchange(
            "stream-alpha-kernel",
            &ke_jwt,
            &virtual_api_login_token,
            Some(kernel_audience),
            None,
        )
        .await;
    assert_eq!(
        status, 403,
        "D19: stream-alpha-login token must be refused by stream-alpha-kernel exchange: {body}"
    );
    let beta_ke_jwt = make_stream_assertion(&key_b, &beta, STREAM_KERNEL_EXCHANGE_SUBJECT);
    let (status, _) = server
        .present_token_exchange(
            "stream-alpha-kernel",
            &beta_ke_jwt,
            &human_subject_token,
            Some(kernel_audience),
            None,
        )
        .await;
    assert!(status == 400 || status == 401);

    // 5. Comprehensive drift repair on `stream-alpha-kernel` (fields, attributes, mappers, scopes,
    //    AND omitted list-response fallback).
    server.mutate_client_by_client_id("stream-alpha-kernel", |c| {
        c.insert("serviceAccountsEnabled".to_owned(), Value::Bool(true));
        c.insert("authorizationServicesEnabled".to_owned(), Value::Bool(true));
        c.insert("fullScopeAllowed".to_owned(), Value::Bool(true));
        c.insert(
            "redirectUris".to_owned(),
            json!(["https://evil.example.invalid/cb"]),
        );
        c.insert("webOrigins".to_owned(), json!(["*"]));
        let attrs = c["attributes"].as_object_mut().unwrap();
        attrs.insert(
            ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED.to_owned(),
            Value::String("false".to_owned()),
        );
        attrs.insert(
            ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED.to_owned(),
            Value::String("SAME_SESSION".to_owned()),
        );
        attrs.insert(
            ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT.to_owned(),
            Value::String("true".to_owned()),
        );
        attrs.insert(
            ATTR_USE_REFRESH_TOKENS.to_owned(),
            Value::String("true".to_owned()),
        );
        attrs.insert(
            ATTR_ACCESS_TOKEN_LIFESPAN.to_owned(),
            Value::String("3600".to_owned()),
        );
        attrs.insert(
            "oauth2.jwt.authorization.grant.enabled".to_owned(),
            Value::String("true".to_owned()),
        );
        attrs.insert(
            ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN.to_owned(),
            Value::String("true".to_owned()),
        );
        c.insert(
            "defaultClientScopes".to_owned(),
            json!(["basic", "roles", "kc-admin-api"]),
        );
        c.insert("optionalClientScopes".to_owned(), json!(["offline_access"]));
        let mappers = c["protocolMappers"].as_array_mut().unwrap();
        // Tamper kernel-audience (wrong custom aud + injected client aud), flip kernel-human,
        // drop kernel-roles, add rogue mapper.
        mappers.retain(|m| m["name"] != MAPPER_KERNEL_ROLES);
        for m in mappers.iter_mut() {
            if m["name"] == MAPPER_KERNEL_AUDIENCE {
                m["config"]["included.custom.audience"] = Value::String("wrong-aud".to_owned());
                m["config"]["included.client.audience"] =
                    Value::String("realm-management".to_owned());
            } else if m["name"] == MAPPER_KERNEL_HUMAN {
                m["config"]["claim.value"] = Value::String("false".to_owned());
                m["config"]["jsonType.label"] = Value::String("String".to_owned());
            }
        }
        mappers.push(json!({
            "id": "rogue-ke-mapper",
            "name": "rogue-extra",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "consentRequired": false,
            "config": {"claim.name": "admin", "claim.value": "true", "access.token.claim": "true"}
        }));
    });
    server.state.lock().unwrap().omit_mappers_in_client_list = true;
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    server.state.lock().unwrap().omit_mappers_in_client_list = false;
    let repaired = server
        .get_client_by_client_id("stream-alpha-kernel")
        .unwrap();
    assert_eq!(repaired["serviceAccountsEnabled"], Value::Bool(false));
    assert_eq!(repaired["authorizationServicesEnabled"], Value::Bool(false));
    assert_eq!(repaired["fullScopeAllowed"], Value::Bool(false));
    assert_eq!(repaired["redirectUris"], json!([]));
    assert_eq!(repaired["webOrigins"], json!([]));
    assert_eq!(
        repaired["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED],
        "true"
    );
    assert_eq!(
        repaired["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_REFRESH_ENABLED],
        "NO"
    );
    assert_eq!(
        repaired["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ALLOW_EXPIRATION_AFTER_SUBJECT],
        "false"
    );
    assert_eq!(repaired["attributes"][ATTR_USE_REFRESH_TOKENS], "false");
    assert_eq!(
        repaired["attributes"][ATTR_ACCESS_TOKEN_LIFESPAN],
        KERNEL_EXCHANGE_ACCESS_TOKEN_LIFESPAN_SECS
    );
    assert_eq!(
        repaired["attributes"]["oauth2.jwt.authorization.grant.enabled"],
        "false"
    );
    assert_eq!(
        repaired["attributes"][ATTR_USE_LIGHTWEIGHT_ACCESS_TOKEN],
        "false"
    );
    assert_eq!(
        repaired["defaultClientScopes"],
        json!([LOGIN_DEFAULT_CLIENT_SCOPE])
    );
    assert_eq!(repaired["optionalClientScopes"], json!([]));
    assert_eq!(repaired["protocolMappers"].as_array().unwrap().len(), 3);
    let rep_aud = find_mapper(&repaired, MAPPER_KERNEL_AUDIENCE);
    assert_eq!(
        rep_aud["config"]["included.custom.audience"],
        kernel_audience
    );
    assert!(rep_aud["config"]["included.client.audience"].is_null());
    let rep_human = find_mapper(&repaired, MAPPER_KERNEL_HUMAN);
    assert_eq!(rep_human["config"]["claim.value"], "true");
    assert_eq!(rep_human["config"]["jsonType.label"], "boolean");
    let rep_roles = find_mapper(&repaired, MAPPER_KERNEL_ROLES);
    assert_eq!(rep_roles["config"]["claim.name"], "roles");
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    // Opting into `isolatedConfirmationOrigin: true` adds `kernel-channel` (`first-party`),
    // and reverting to `false` removes it cleanly.
    let isolated_target = alpha_kernel_target
        .clone()
        .with_isolated_confirmation_origin(true);
    assert_eq!(
        reconciler
            .reconcile_stream(&isolated_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    let isolated_ke = server
        .get_client_by_client_id("stream-alpha-kernel")
        .unwrap();
    assert_eq!(isolated_ke["protocolMappers"].as_array().unwrap().len(), 4);
    let iso_chan = find_mapper(&isolated_ke, MAPPER_KERNEL_CHANNEL);
    assert_eq!(iso_chan["config"]["claim.name"], "nexus_channel");
    assert_eq!(iso_chan["config"]["claim.value"], CHANNEL_FIRST_PARTY);
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert_eq!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .unwrap()["protocolMappers"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // 6. Stream-name collision protection: while `alpha` owns `stream-alpha-kernel`, reconciling
    //    a Stream named `alpha-kernel` MUST fail closed on both upsert and detach!
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha_kernel_sibling.clone(),
                Lifecycle::Active
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha_kernel_sibling,
                Lifecycle::Detached
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .unwrap()["attributes"]["workspace.stream"],
        "alpha"
    );

    // 7. Unmanaged pre-existing `stream-unmanaged-kernel` fails closed on upsert (both usesKernel
    //    true and false) and delete with zero writes!
    let mut manual_ke = Map::new();
    manual_ke.insert("id".to_owned(), Value::String("manual-ke-uuid".to_owned()));
    manual_ke.insert(
        "clientId".to_owned(),
        Value::String("stream-unmanaged-kernel".to_owned()),
    );
    manual_ke.insert("publicClient".to_owned(), Value::Bool(false));
    server.insert_preexisting_client("manual-ke-uuid", manual_ke);
    let unmanaged = StreamName::parse("unmanaged").unwrap();
    for target in [
        StreamIdentityTarget::new(unmanaged.clone(), Lifecycle::Active).with_uses_kernel(true),
        StreamIdentityTarget::new(unmanaged.clone(), Lifecycle::Active).with_uses_kernel(false),
        StreamIdentityTarget::new(unmanaged, Lifecycle::Detached),
    ] {
        assert_eq!(
            reconciler
                .reconcile_stream(&target)
                .await
                .unwrap_err()
                .code(),
            "identity-ownership-conflict"
        );
    }
    assert!(server.get_client_by_client_id("stream-unmanaged").is_none());

    // 8. Event-driven wake (`send_access_changes`): flipping `uses_kernel` emits
    //    `IdentityTrigger::Stream(target)` immediately!
    let alpha_non_kernel_target =
        StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active).with_uses_kernel(false);
    let wake_source = StaticStreamSource::default();
    wake_source.set(vec![
        alpha_kernel_target.clone().with_access_revision("rv-1"),
    ]);
    let seen = seed_access(&wake_source).await;
    let (tx, mut rx) = mpsc::channel(8);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let poller = tokio::spawn({
        let src = wake_source.clone();
        async move {
            send_access_changes(&src, &tx, Duration::from_millis(20), seen, &mut cancel_rx).await;
        }
    });
    let flipped = alpha_non_kernel_target.clone().with_access_revision("rv-1");
    wake_source.set(vec![flipped.clone()]);
    assert_eq!(
        next_trigger(&mut rx).await,
        Some(IdentityTrigger::Stream(Box::new(flipped.clone()))),
        "usesKernel flip must trigger immediate identity reconciliation"
    );
    let flipped_iso = flipped.with_isolated_confirmation_origin(true);
    wake_source.set(vec![flipped_iso.clone()]);
    assert_eq!(
        next_trigger(&mut rx).await,
        Some(IdentityTrigger::Stream(Box::new(flipped_iso))),
        "isolatedConfirmationOrigin flip must trigger immediate identity reconciliation"
    );
    let _ = cancel_tx.send(true);
    let _ = poller.await;

    // 9. Transitions: `sleeping` preserves `stream-alpha-kernel`; `usesKernel: true -> false`
    //    removes `stream-alpha-kernel` cleanly while preserving `stream-alpha` and
    //    `stream-alpha-login`; re-enabling recreates it; partial-delete + `detached` removes all!
    assert_eq!(
        reconciler
            .reconcile_stream(
                &StreamIdentityTarget::new(alpha.clone(), Lifecycle::Sleeping)
                    .with_uses_kernel(true)
            )
            .await
            .unwrap()
            .action,
        ReconcileAction::PreservedSleeping
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .is_some()
    );

    // `usesKernel: true -> false` removes `stream-alpha-kernel` cleanly.
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_non_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .is_none()
    );
    assert!(server.get_client_by_client_id("stream-alpha").is_some());
    assert!(
        server
            .get_client_by_client_id("stream-alpha-login")
            .is_some()
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_non_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );

    // Re-enable `usesKernel: true` -> recreates `stream-alpha-kernel`, then simulate partial
    // delete leaving ONLY `stream-alpha-kernel` and verify `find_remaining_stream_registration`,
    // `has_stream_client_jwks`, and `detached` teardown!
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_kernel_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    {
        let mut st = server.state.lock().unwrap();
        st.idps.remove("stream-alpha");
        st.clients.retain(|_, c| {
            let cid = c.get("clientId").and_then(Value::as_str);
            cid != Some("stream-alpha") && cid != Some("stream-alpha-login")
        });
    }
    assert_eq!(
        reconciler
            .adapter()
            .find_remaining_stream_registration(&alpha, &alpha_issuer)
            .await
            .unwrap(),
        Some("stream-alpha-kernel".to_owned())
    );
    assert!(
        reconciler
            .adapter()
            .has_stream_client_jwks(&alpha, &alpha_issuer)
            .await
            .unwrap()
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert_eq!(
        reconciler
            .adapter()
            .find_remaining_stream_registration(&alpha, &alpha_issuer)
            .await
            .unwrap(),
        None
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-kernel")
            .is_none()
    );
    assert!(
        reconciler
            .adapter()
            .has_stream_client_jwks(&beta, &beta_issuer)
            .await
            .unwrap(),
        "detaching alpha must leave beta intact"
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Opt-In Live vCluster `/openid/v1/jwks` Sandbox Verifier (U4)
// ============================================================================

#[tokio::test]
#[ignore = "requires live vCluster kubeconfig path in WS6_LIVE_VCLUSTER_KUBECONFIG"]
async fn live_vcluster_jwks_sandbox_verifier() {
    let kubeconfig_path = std::env::var("WS6_LIVE_VCLUSTER_KUBECONFIG")
        .expect("WS6_LIVE_VCLUSTER_KUBECONFIG must point to a live vCluster kubeconfig file");
    let kubeconfig_yaml = fs::read_to_string(&kubeconfig_path).unwrap();
    let stream = StreamName::parse("sandbox-live").unwrap();

    let policy = VirtualClusterTlsPolicy::verified_tls_any_host_for_tests(Duration::from_secs(15));
    let jwks = fetch_jwks_from_kubeconfig_yaml(&stream, &kubeconfig_yaml, &policy)
        .await
        .expect(
            "live vCluster /openid/v1/jwks must pass verified TLS + strict PublicJwks validation",
        );

    assert!(
        !jwks.keys().is_empty(),
        "live vCluster must publish at least one public signing key"
    );
    let canonical = jwks.to_canonical_json().unwrap();
    assert_eq!(
        PublicJwks::parse_and_validate(canonical.as_bytes()).unwrap(),
        jwks
    );

    let ctrl_key = TestRsaKeypair::from_prime_offsets("live-ctrl-1", KEY_PAIR_CONTROLLER);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let server = MockKeycloakServer::start(
        "sandbox-realm",
        "workspace-controller-sandbox",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "lv-00001");
    let sa_path = write_temp_sa_token("ws6-live-vc", &ctrl_jwt);
    let adapter = KeycloakIdentityAdapter::new(
        server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
    )
    .unwrap();
    let issuer = StreamSaIssuer::for_stream(&stream, "streams.sandbox.example.org").unwrap();
    assert_eq!(
        adapter
            .upsert_stream_client_jwks(&stream, &issuer, &jwks, false, false, false, &[], None)
            .await
            .unwrap(),
        UpsertOutcome::Created
    );
    assert_eq!(
        adapter
            .upsert_stream_client_jwks(&stream, &issuer, &jwks, false, false, false, &[], None)
            .await
            .unwrap(),
        UpsertOutcome::Unchanged
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// Live Keycloak Container (`make verify-identity-live`, U5)
// ============================================================================

/// Plain HTTP access to the live Keycloak container through kube's client, as the adapter uses.
struct LiveKeycloak {
    http: kube::Client,
    realm: String,
}

impl LiveKeycloak {
    fn new(base_url: &str, realm: &str) -> Self {
        let config = kube::Config::new(base_url.parse().unwrap());
        Self {
            http: kube::Client::try_from(config).unwrap(),
            realm: realm.to_owned(),
        }
    }

    async fn send(
        &self,
        method: http::Method,
        path: &str,
        bearer: Option<&str>,
        content_type: &str,
        body: Vec<u8>,
    ) -> (u16, Value) {
        self.send_with_headers(method, path, bearer, content_type, &[], body)
            .await
    }

    async fn send_with_headers(
        &self,
        method: http::Method,
        path: &str,
        bearer: Option<&str>,
        content_type: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (u16, Value) {
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::ACCEPT, "application/json");
        if let Some(token) = bearer {
            request = request.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (k, v) in extra_headers {
            request = request.header(*k, *v);
        }
        if !body.is_empty() {
            request = request.header(http::header::CONTENT_TYPE, content_type);
        }
        let response = self
            .http
            .send(request.body(kube::client::Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect_bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// A fresh bootstrap-admin token; the master realm's tokens live 60 s, shorter than this test.
    async fn master_token(&self) -> String {
        let env = |key: &str| {
            std::env::var(key)
                .map_err(|_| format!("{key} must be set"))
                .unwrap()
        };
        let (status, body) = self
            .token(
                "master",
                &[
                    ("grant_type", "password"),
                    ("client_id", "admin-cli"),
                    ("username", &env("WS_IDENTITY_KEYCLOAK_ADMIN_USER")),
                    ("password", &env("WS_IDENTITY_KEYCLOAK_ADMIN_PASSWORD")),
                ],
            )
            .await;
        assert_eq!(status, 200, "bootstrap admin login failed: {body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// Admin REST API call inside the test realm.
    async fn admin(
        &self,
        method: http::Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let raw = body.map(|b| serde_json::to_vec(&b).unwrap());
        self.send(
            method,
            &format!("/admin/realms/{}{path}", self.realm),
            Some(token),
            "application/json",
            raw.unwrap_or_default(),
        )
        .await
    }

    async fn token(&self, realm: &str, fields: &[(&str, &str)]) -> (u16, Value) {
        self.token_with_headers(realm, &[], fields).await
    }

    async fn token_with_headers(
        &self,
        realm: &str,
        extra_headers: &[(&str, &str)],
        fields: &[(&str, &str)],
    ) -> (u16, Value) {
        let form: Vec<String> = fields
            .iter()
            .map(|(k, v)| format!("{k}={}", url_encode(v)))
            .collect();
        self.send_with_headers(
            http::Method::POST,
            &format!("/realms/{realm}/protocol/openid-connect/token"),
            None,
            "application/x-www-form-urlencoded",
            extra_headers,
            form.join("&").into_bytes(),
        )
        .await
    }

    async fn present_assertion(&self, client_id: &str, jwt: &str) -> (u16, Value) {
        self.token(
            &self.realm,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", jwt),
            ],
        )
        .await
    }

    /// Internal id of the client `client_id`.
    async fn client_uuid(&self, token: &str, client_id: &str) -> String {
        let (status, list) = self
            .admin(
                http::Method::GET,
                &format!("/clients?clientId={}", url_encode(client_id)),
                token,
                None,
            )
            .await;
        assert_eq!(status, 200);
        list[0]["id"].as_str().unwrap().to_owned()
    }

    /// Raw HTTP request returning status, response headers, and UTF-8 body (for PKCE auth/login).
    async fn send_raw(
        &self,
        method: http::Method,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (u16, http::HeaderMap, String) {
        let mut request = http::Request::builder().method(method).uri(path_and_query);
        for (k, v) in extra_headers {
            request = request.header(*k, *v);
        }
        let response = self
            .http
            .send(request.body(kube::client::Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect_bytes().await.unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        (status, headers, text)
    }

    /// Sends a PKCE `S256` authorization request to `/protocol/openid-connect/auth` and returns the
    /// status, headers, and HTML body without logging in (useful for negative `redirect_uri` checks).
    async fn pkce_auth_start(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        code_verifier: &str,
    ) -> (u16, http::HeaderMap, String) {
        let challenge = b64url_encode(&sha256(code_verifier.as_bytes()));
        let auth_path = format!(
            "/realms/{}/protocol/openid-connect/auth?client_id={}&response_type=code&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state=ux1a-state",
            self.realm,
            url_encode(client_id),
            url_encode(redirect_uri),
            url_encode(scope),
            url_encode(&challenge),
        );
        self.send_raw(http::Method::GET, &auth_path, &[], Vec::new())
            .await
    }

    /// Executes the interactive PKCE (`S256`) login portion and returns the authorization code
    /// without calling `/token` yet (allowing custom client-auth headers such as `x-ssl-client-cert`).
    async fn pkce_login_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        username: &str,
        password: &str,
        code_verifier: &str,
    ) -> String {
        let (auth_status, auth_headers, auth_html) = self
            .pkce_auth_start(client_id, redirect_uri, scope, code_verifier)
            .await;
        assert_eq!(
            auth_status, 200,
            "PKCE auth start failed for {client_id} redirect={redirect_uri}: {auth_html}"
        );
        // Extract `<form ... action="...">` URL from Keycloak login page HTML.
        let action_marker = "action=\"";
        let action_start = auth_html
            .find(action_marker)
            .expect("Keycloak login form must contain action URL")
            + action_marker.len();
        let action_end = auth_html[action_start..]
            .find('"')
            .expect("Keycloak login form action closing quote")
            + action_start;
        let action_url = auth_html[action_start..action_end].replace("&amp;", "&");
        let action_path = action_url
            .split_once("/realms/")
            .map(|(_, rest)| format!("/realms/{rest}"))
            .unwrap_or(action_url);

        // Collect all `Set-Cookie` name=value pairs and forward them on the login POST.
        let cookies: Vec<String> = auth_headers
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|raw| raw.split(';').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let cookie_header = cookies.join("; ");
        let form_body = format!(
            "username={}&password={}&credentialId=",
            url_encode(username),
            url_encode(password),
        );
        let (login_status, login_headers, login_body) = self
            .send_raw(
                http::Method::POST,
                &action_path,
                &[
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    ("Cookie", &cookie_header),
                ],
                form_body.into_bytes(),
            )
            .await;
        assert_eq!(
            login_status, 302,
            "PKCE login POST must redirect with code (got {login_status}): {login_body}"
        );
        let location = login_headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("302 login response must include Location header");
        assert!(
            location.starts_with(redirect_uri),
            "302 Location `{location}` must start with requested redirect_uri `{redirect_uri}`"
        );
        let query = location
            .split_once('?')
            .map(|(_, q)| q)
            .expect("302 Location must contain query parameters");
        let params = parse_form_urlencoded(query);
        params
            .get("code")
            .expect("302 Location query must include authorization code")
            .clone()
    }

    /// Executes a complete live OAuth 2.1 Authorization Code + PKCE (`S256`) login flow against
    /// Keycloak 26.8.2 and exchanges the authorization code for an access token.
    async fn pkce_login_token(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        username: &str,
        password: &str,
        code_verifier: &str,
    ) -> (u16, Value) {
        self.pkce_login_token_with_headers(
            client_id,
            redirect_uri,
            scope,
            username,
            password,
            code_verifier,
            &[],
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "PKCE login test helper accepts explicit OAuth parameters and custom token headers"
    )]
    async fn pkce_login_token_with_headers(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        username: &str,
        password: &str,
        code_verifier: &str,
        token_headers: &[(&str, &str)],
    ) -> (u16, Value) {
        let code = self
            .pkce_login_code(
                client_id,
                redirect_uri,
                scope,
                username,
                password,
                code_verifier,
            )
            .await;
        self.token_with_headers(
            &self.realm,
            token_headers,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", &code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", code_verifier),
            ],
        )
        .await
    }
}

impl AssertionTarget for LiveKeycloak {
    async fn present(&self, client_id: &str, jwt: &str) -> (u16, String) {
        let (status, body) = self.present_assertion(client_id, jwt).await;
        (status, body.to_string())
    }
}

#[tokio::test]
#[ignore = "requires the Keycloak container started by `make verify-identity-live`"]
async fn keycloak_live_registers_rotates_removes_and_refuses_foreign_assertions() {
    let env = |key: &str| std::env::var(key).unwrap_or_else(|_| panic!("{key} must be set"));
    let base_url = env("WS_IDENTITY_KEYCLOAK_URL");
    let realm = "werkhof-live";
    let kc = LiveKeycloak::new(&base_url, realm);
    let realm_issuer = format!("{base_url}/realms/{realm}");
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let ctrl_client_id = "workspace-controller";
    let ctrl_sub = CONTROLLER_SA_SUBJECT;
    let entry_domain = "streams.werkhof.example.org";
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-live", KEY_PAIR_CONTROLLER);
    let key_a1 = TestRsaKeypair::from_prime_offsets("alpha-k1", KEY_PAIR_STREAM_A_V1);
    let key_a2 = TestRsaKeypair::from_prime_offsets("alpha-k2", KEY_PAIR_STREAM_A_V2);
    let key_b1 = TestRsaKeypair::from_prime_offsets("beta-k1", KEY_PAIR_STREAM_B_V1);

    // --- What the installed Keycloak provides before the controller runs (installation setup).
    let admin = kc.master_token().await;
    let post = http::Method::POST;
    let (status, _) = kc
        .send(
            post.clone(),
            "/admin/realms",
            Some(&admin),
            "application/json",
            serde_json::to_vec(&json!({
                "realm": realm,
                "enabled": true,
                "attributes": {
                    "allowedProtocolMapperTypesForClientAdministrators": "oidc-audience-mapper,oidc-group-membership-mapper,oidc-hardcoded-claim-mapper",
                },
            }))
            .unwrap(),
        )
        .await;
    assert_eq!(status, 201);
    // The host cluster's issuer. On a host this is Keycloak's `kubernetes` provider reading the
    // issuer's key set (reuse permitted, 3600 s *(unverified)*, SPEC.md §14.1 U5); with no API
    // server here, a static key set. Reuse is needed: identity and Git present the same token.
    let ctrl_jwks = json!({ "keys": [ctrl_key.public_jwk_value()] }).to_string();
    let host_idp = json!({
        "alias": "host-cluster", "providerId": "oidc", "enabled": true, "hideOnLogin": true,
        "config": {
            "issuer": host_issuer, "useJwksUrl": "false", "validateSignature": "true",
            "publicKeySignatureVerifier": ctrl_jwks, "supportsClientAssertions": "true",
            "supportsClientAssertionReuse": "true", "fedClientAssertionMaxExp": "3600",
        },
    });
    let (status, body) = kc
        .admin(
            post.clone(),
            "/identity-provider/instances",
            &admin,
            Some(host_idp),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let ctrl_client = json!({
        "clientId": ctrl_client_id, "enabled": true, "publicClient": false,
        "serviceAccountsEnabled": true, "standardFlowEnabled": false,
        "directAccessGrantsEnabled": false, "fullScopeAllowed": false,
        "clientAuthenticatorType": "federated-jwt",
        "attributes": {"jwt.credential.issuer": "host-cluster", "jwt.credential.sub": ctrl_sub},
    });
    let (status, body) = kc
        .admin(post.clone(), "/clients", &admin, Some(ctrl_client))
        .await;
    assert_eq!(status, 201, "{body}");
    let ctrl_uuid = kc.client_uuid(&admin, ctrl_client_id).await;
    let rm_uuid = kc.client_uuid(&admin, "realm-management").await;
    let mut roles = Vec::new();
    for role in ["manage-clients", "manage-identity-providers"] {
        let path = format!("/clients/{rm_uuid}/roles/{role}");
        roles.push(kc.admin(http::Method::GET, &path, &admin, None).await.1);
    }
    let path = format!("/clients/{ctrl_uuid}/service-account-user");
    let (_, sa_user) = kc.admin(http::Method::GET, &path, &admin, None).await;
    let path = format!(
        "/users/{}/role-mappings/clients/{rm_uuid}",
        sa_user["id"].as_str().unwrap()
    );
    let (status, _) = kc
        .admin(
            post.clone(),
            &path,
            &admin,
            Some(Value::Array(roles.clone())),
        )
        .await;
    assert_eq!(status, 204);
    // With full scope off, the roles reach a token only through the `kc-admin-api` client scope.
    let (_, scopes) = kc
        .admin(http::Method::GET, "/client-scopes", &admin, None)
        .await;
    let scope_id = scopes
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == ADMIN_API_SCOPE)
        .and_then(|s| s["id"].as_str())
        .unwrap()
        .to_owned();
    let path = format!("/client-scopes/{scope_id}/scope-mappings/clients/{rm_uuid}");
    let (status, _) = kc
        .admin(post.clone(), &path, &admin, Some(Value::Array(roles)))
        .await;
    assert_eq!(status, 204);

    let ctrl_jwt = make_controller_sa_jwt(&ctrl_key, host_issuer, &realm_issuer, "live-0001");
    let sa_path = write_temp_sa_token("ws6-keycloak-live", &ctrl_jwt);
    let mut cfg = KeycloakAdapterConfig::new(
        format!("{base_url}/admin/realms/{realm}"),
        format!("{realm_issuer}/protocol/openid-connect/token"),
        ctrl_client_id,
    )
    .allow_loopback_http_for_tests();
    cfg.sa_token_path = sa_path.clone();
    let kernel_audience = "werkhof-kernel-api";
    cfg.kernel_audience = Some(kernel_audience.to_owned());
    let adapter = KeycloakIdentityAdapter::new(cfg).unwrap();
    let alpha = StreamName::parse("alpha").unwrap();
    let beta = StreamName::parse("beta").unwrap();
    let alpha_issuer = StreamSaIssuer::for_stream(&alpha, entry_domain).unwrap();

    // The adapter asks for the admin scope; until the client may carry it, Keycloak refuses the
    // exchange, a refusal that is not retried.
    let err = adapter
        .has_stream_client_jwks(&alpha, &alpha_issuer)
        .await
        .unwrap_err();
    println!("admin scope not yet on the client: {err:?}");
    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeFailed {
                status_code: Some(400),
                ..
            }
        ) && err.class() == ErrorClass::Invalid,
        "{err:?}"
    );
    let admin = kc.master_token().await;
    let path = format!("/clients/{ctrl_uuid}/optional-client-scopes/{scope_id}");
    let (status, _) = kc.admin(http::Method::PUT, &path, &admin, None).await;
    assert_eq!(status, 204);

    // A token of the same client without the scope, as the Git service receives it, carries
    // neither the admin scope nor the realm-management roles, and the admin API refuses it.
    let (status, body) = kc
        .token(
            realm,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", ctrl_client_id),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &ctrl_jwt),
            ],
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let git_token = body["access_token"].as_str().unwrap().to_owned();
    let git_claims = decode_jwt_part(&git_token, 1).unwrap();
    println!(
        "token without the admin scope: scope={} aud={} resource_access={}",
        git_claims["scope"], git_claims["aud"], git_claims["resource_access"]
    );
    assert!(
        !git_claims["scope"]
            .as_str()
            .unwrap_or("")
            .split(' ')
            .any(|s| s == ADMIN_API_SCOPE)
    );
    assert!(git_claims["resource_access"]["realm-management"].is_null());
    let (status, _) = kc
        .admin(http::Method::GET, "/clients", &git_token, None)
        .await;
    assert_eq!(status, 401);

    // --- Registration of two Streams' key sets by the adapter.
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a1]);
    fetcher.set_keys("beta", &[&key_b1]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        adapter,
    );
    let reconcile = |stream: &StreamName, lifecycle: Lifecycle| {
        let uses_kernel = stream.as_str() == "alpha";
        let target =
            StreamIdentityTarget::new(stream.clone(), lifecycle).with_uses_kernel(uses_kernel);
        let reconciler = &reconciler;
        async move { reconciler.reconcile_stream(&target).await.unwrap().action }
    };
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Created
    );
    assert_eq!(
        reconcile(&beta, Lifecycle::Active).await,
        ReconcileAction::Created
    );
    // Idempotent against the product's own representation (generated `secret`, extra fields,
    // server-assigned protocolMapper UUIDs and Set-ordered redirectUris).
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Unchanged
    );

    // Verify per-Stream public PKCE human login client (`stream-alpha-login`) and live Keycloak
    // `/clients/{id}/protocol-mappers/models` drift repair.
    let admin = kc.master_token().await;
    let (_, login_clients) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-login",
            &admin,
            None,
        )
        .await;
    let login_client = &login_clients[0];
    let login_uuid = login_client["id"].as_str().unwrap().to_owned();
    assert_eq!(login_client["publicClient"], Value::Bool(true));
    assert_eq!(login_client["standardFlowEnabled"], Value::Bool(true));
    assert_eq!(login_client["fullScopeAllowed"], Value::Bool(false));
    assert_eq!(
        login_client["attributes"][ATTR_PKCE_CODE_CHALLENGE_METHOD],
        LOGIN_PKCE_METHOD
    );
    assert_eq!(
        login_client["attributes"][ATTR_ACCESS_TOKEN_LIFESPAN],
        LOGIN_ACCESS_TOKEN_LIFESPAN_SECS
    );
    let (_, live_mappers) = kc
        .admin(
            http::Method::GET,
            &format!("/clients/{login_uuid}/protocol-mappers/models"),
            &admin,
            None,
        )
        .await;
    assert_eq!(live_mappers.as_array().unwrap().len(), 3);

    // Tamper `stream-audience` and inject a rogue audience mapper directly in Keycloak, then verify
    // reconciler repairs both via the sub-resource and returns to idempotent `Unchanged`.
    let aud_mapper = live_mappers
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == MAPPER_STREAM_AUDIENCE)
        .unwrap()
        .clone();
    let aud_mapper_id = aud_mapper["id"].as_str().unwrap().to_owned();
    let mut tampered_aud = aud_mapper;
    tampered_aud["config"]["included.custom.audience"] = Value::String("wrong-aud".to_owned());
    let (status, body) = kc
        .admin(
            http::Method::PUT,
            &format!("/clients/{login_uuid}/protocol-mappers/models/{aud_mapper_id}"),
            &admin,
            Some(tampered_aud),
        )
        .await;
    assert_eq!(status, 204, "tampering live mapper failed: {body}");
    let (status, body) = kc
        .admin(
            http::Method::POST,
            &format!("/clients/{login_uuid}/protocol-mappers/models"),
            &admin,
            Some(json!({
                "name": "rogue-kernel-aud",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "consentRequired": false,
                "config": {
                    "included.custom.audience": "kernel-api",
                    "id.token.claim": "true",
                    "access.token.claim": "true",
                }
            })),
        )
        .await;
    assert_eq!(status, 201, "adding rogue live mapper failed: {body}");
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Updated
    );
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Unchanged
    );
    let (_, repaired_mappers) = kc
        .admin(
            http::Method::GET,
            &format!("/clients/{login_uuid}/protocol-mappers/models"),
            &admin,
            None,
        )
        .await;
    let repaired_arr = repaired_mappers.as_array().unwrap();
    assert_eq!(repaired_arr.len(), 3);
    assert!(
        repaired_arr
            .iter()
            .any(|m| m["name"] == MAPPER_STREAM_AUDIENCE
                && m["config"]["included.custom.audience"] == "stream-alpha"
                && m["config"]["id.token.claim"] == "true")
    );

    // W5 live Keycloak 26.8.2 verification: `stream-alpha-kernel` exists for `usesKernel: true`
    // (`alpha`), is absent for `usesKernel: false` (`beta`), refuses `client_credentials` (401),
    // executes real RFC 8693 Standard Token Exchange yielding `aud: <kernel_audience>`, unchanged
    // `sub`, `roles`, and boolean `human: true`, and refuses a `stream-alpha-login` token (403).
    let (_, beta_ke_clients) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-beta-kernel",
            &admin,
            None,
        )
        .await;
    assert!(
        beta_ke_clients.as_array().unwrap().is_empty(),
        "usesKernel: false Stream beta must not create stream-beta-kernel"
    );
    let (_, alpha_ke_clients) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-kernel",
            &admin,
            None,
        )
        .await;
    let alpha_ke = &alpha_ke_clients[0];
    assert_eq!(alpha_ke["publicClient"], Value::Bool(false));
    assert_eq!(alpha_ke["serviceAccountsEnabled"], Value::Bool(false));
    assert_eq!(alpha_ke["clientAuthenticatorType"], "federated-jwt");
    assert_eq!(
        alpha_ke["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED],
        "true"
    );
    assert_eq!(
        alpha_ke["attributes"]["jwt.credential.sub"],
        STREAM_KERNEL_EXCHANGE_SUBJECT
    );
    // Register a target realm client named `<kernel_audience>`, a synthetic human user in group
    // `/werkhof/alpha/pruefer`, and a BFF direct-grant test client emitting `aud: stream-alpha-kernel`
    // so real Keycloak 26.8.2 executes the full RFC 8693 token exchange end-to-end.
    let (status, body) = kc
        .admin(
            post.clone(),
            "/clients",
            &admin,
            Some(json!({
                "clientId": kernel_audience,
                "enabled": true,
                "publicClient": false,
                "bearerOnly": true,
            })),
        )
        .await;
    assert_eq!(status, 201, "create kernel audience client: {body}");
    let (status, body) = kc
        .admin(
            post.clone(),
            "/clients",
            &admin,
            Some(json!({
                "clientId": "alpha-bff-test",
                "enabled": true,
                "publicClient": true,
                "directAccessGrantsEnabled": true,
                "protocolMappers": [{
                    "name": "bff-exchange-aud",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "consentRequired": false,
                    "config": {
                        "included.client.audience": "stream-alpha-kernel",
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    }
                }]
            })),
        )
        .await;
    assert_eq!(status, 201, "create bff test client: {body}");
    let (status, body) = kc
        .admin(
            post.clone(),
            "/clients",
            &admin,
            Some(json!({
                "clientId": "alpha-vapi-login-test",
                "enabled": true,
                "publicClient": true,
                "directAccessGrantsEnabled": true,
                "defaultClientScopes": ["basic"],
                "optionalClientScopes": [],
                "protocolMappers": [{
                    "name": "vapi-only-aud",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-audience-mapper",
                    "consentRequired": false,
                    "config": {
                        "included.custom.audience": "stream-alpha",
                        "access.token.claim": "true",
                        "id.token.claim": "false",
                    }
                }]
            })),
        )
        .await;
    assert_eq!(status, 201, "create vapi login test client: {body}");
    let (status, body) = kc
        .admin(
            post.clone(),
            "/groups",
            &admin,
            Some(json!({"name": "werkhof"})),
        )
        .await;
    assert_eq!(status, 201, "create root group: {body}");
    let (_, groups) = kc.admin(http::Method::GET, "/groups", &admin, None).await;
    let root_gid = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "werkhof")
        .expect("werkhof group must exist")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, body) = kc
        .admin(
            post.clone(),
            &format!("/groups/{root_gid}/children"),
            &admin,
            Some(json!({"name": "alpha"})),
        )
        .await;
    assert_eq!(status, 201, "create alpha subgroup: {body}");
    let alpha_gid = body["id"].as_str().unwrap().to_owned();
    let (status, body) = kc
        .admin(
            post.clone(),
            &format!("/groups/{alpha_gid}/children"),
            &admin,
            Some(json!({"name": "pruefer"})),
        )
        .await;
    assert_eq!(status, 201, "create pruefer subgroup: {body}");
    let role_gid = body["id"].as_str().unwrap().to_owned();
    let (status, body) = kc
        .admin(
            post.clone(),
            "/users",
            &admin,
            Some(json!({
                "username": "human-alpha-1",
                "firstName": "Test",
                "lastName": "Human",
                "email": "human-alpha-1@werkhof.example.invalid",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{"type": "password", "value": "synthetic-test-pass-1", "temporary": false}],
            })),
        )
        .await;
    assert_eq!(status, 201, "create human user: {body}");
    let (_, users) = kc
        .admin(
            http::Method::GET,
            "/users?username=human-alpha-1",
            &admin,
            None,
        )
        .await;
    let human_sub = users[0]["id"].as_str().unwrap().to_owned();
    let (status, _) = kc
        .admin(
            http::Method::PUT,
            &format!("/users/{human_sub}/groups/{role_gid}"),
            &admin,
            None,
        )
        .await;
    assert_eq!(status, 204);
    let (status, bff_tok) = kc
        .token(
            realm,
            &[
                ("grant_type", "password"),
                ("client_id", "alpha-bff-test"),
                ("username", "human-alpha-1"),
                ("password", "synthetic-test-pass-1"),
            ],
        )
        .await;
    assert_eq!(status, 200, "bff password grant failed: {bff_tok}");
    let subject_tok = bff_tok["access_token"].as_str().unwrap().to_owned();
    let subject_exp = decode_jwt_part(&subject_tok, 1).unwrap()["exp"]
        .as_u64()
        .unwrap();
    let (status, vapi_tok) = kc
        .token(
            realm,
            &[
                ("grant_type", "password"),
                ("client_id", "alpha-vapi-login-test"),
                ("username", "human-alpha-1"),
                ("password", "synthetic-test-pass-1"),
            ],
        )
        .await;
    assert_eq!(status, 200, "vapi password grant failed: {vapi_tok}");
    let vapi_subject_tok = vapi_tok["access_token"].as_str().unwrap().to_owned();

    let now_ke = unix_now_secs();
    let ke_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": STREAM_KERNEL_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("live-ke-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    // `client_credentials` MUST be refused on `stream-alpha-kernel` (`serviceAccountsEnabled: false`).
    let (status, _) = kc
        .present_assertion("stream-alpha-kernel", &ke_assertion)
        .await;
    assert_eq!(status, 401);
    // Real Keycloak 26.8.2 RFC 8693 standard token exchange yields `aud`, `sub`, `roles`, `human: true`,
    // with `exp` capped at `subject_token.exp`.
    let (status, exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &ke_assertion),
                ("subject_token", &subject_tok),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(status, 200, "live RFC 8693 exchange failed: {exchanged}");
    let ex_claims = decode_jwt_part(exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(ex_claims["sub"], human_sub);
    assert_eq!(ex_claims["aud"], kernel_audience);
    assert_eq!(ex_claims["human"], Value::Bool(true));
    assert_eq!(ex_claims["roles"], json!(["/werkhof/alpha/pruefer"]));
    assert!(
        ex_claims["exp"].as_u64().unwrap() <= subject_exp,
        "exchanged token exp must not outlive subject_token exp"
    );
    // Live negative checks: D19 token without `stream-alpha-kernel` in `aud` -> 403; refresh token
    // request -> 400.
    let (status, vapi_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &ke_assertion),
                ("subject_token", &vapi_subject_tok),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 403,
        "D19: virtual-API-scoped token must be refused by live Keycloak exchange: {vapi_refused}"
    );
    let (status, refresh_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &ke_assertion),
                ("subject_token", &subject_tok),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:refresh_token",
                ),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 400,
        "refresh_token exchange must be refused on stream-alpha-kernel: {refresh_refused}"
    );
    // Live `usesKernel: true -> false` removes `stream-alpha-kernel`, then `true` recreates it.
    assert_eq!(
        reconciler
            .reconcile_stream(
                &StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
                    .with_uses_kernel(false)
            )
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    let (_, after_drop_ke) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-kernel",
            &admin,
            None,
        )
        .await;
    assert!(after_drop_ke.as_array().unwrap().is_empty());
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Created
    );

    let mint = |key: &TestRsaKeypair, stream: &StreamName| {
        make_workload_sa_jwt(key, stream, entry_domain, &realm_issuer)
    };
    let mint_a = || mint(&key_a1, &alpha);
    let mint_b = || mint(&key_b1, &beta);

    // Own client accepted; the exchanged token comes from `identity.issuer` for that client.
    let (status, token) = kc.present_assertion("stream-alpha", &mint_a()).await;
    assert_eq!(status, 200, "{token}");
    let claims = decode_jwt_part(token["access_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(claims["iss"], realm_issuer.as_str());
    assert_eq!(claims["azp"], "stream-alpha");
    assert_eq!(claims["preferred_username"], "service-account-stream-alpha");
    assert!(claims["sub"].as_str().is_some_and(|s| !s.is_empty()));

    // W16: each Stream's assertion only for its own client; a forged issuer fails the signature.
    assert_cross_stream_isolation(&kc, "stream-alpha", "stream-beta", &mint_a, &mint_b)
        .await
        .unwrap();
    let (status, _) = kc
        .present_assertion("stream-beta", &mint(&key_a1, &beta))
        .await;
    assert_eq!(status, 401);

    // Reuse within the 600 s age: the same token twice, also one issued 400 s ago, beyond
    // Keycloak's default age of 300 s for an `oidc` provider.
    let now = unix_now_secs();
    let sub = STREAM_WORKLOAD_SUBJECT;
    let signed = |iat: u64, exp: u64, aud: Value, sub: &str| {
        key_a1.sign_rs256_jwt(&json!({
            "iss": alpha_issuer.as_str(), "sub": sub, "aud": aud,
            "jti": format!("live-{iat}-{exp}"), "iat": iat, "exp": exp,
        }))
    };
    let aud = json!(realm_issuer);
    for jwt in [mint_a(), signed(now - 400, now + 200, aud.clone(), sub)] {
        for _ in 0..2 {
            let (status, body) = kc.present_assertion("stream-alpha", &jwt).await;
            assert_eq!(status, 200, "{body}");
        }
    }

    // Negative cases: each hits exactly one cause and asserts Keycloak's reason for it.
    let token_endpoint = json!(format!("{realm_issuer}/protocol/openid-connect/token"));
    let two_aud = json!([realm_issuer, "https://other.example.org"]);
    let other_sub = "system:serviceaccount:default:other";
    let refused = [
        (
            "expired within its age",
            signed(now - 200, now - 10, aud.clone(), sub),
            400,
            "Token is not active",
        ),
        (
            "issued more than 600 s ago",
            signed(now - 700, now + 100, aud.clone(), sub),
            400,
            "Token was issued too far in the past to be used now",
        ),
        (
            "token endpoint as audience",
            signed(now, now + 600, token_endpoint, sub),
            400,
            "Invalid token audience",
        ),
        (
            "second audience",
            signed(now, now + 600, two_aud, sub),
            400,
            "Multiple audiences not allowed",
        ),
        (
            "another subject",
            signed(now, now + 600, aud.clone(), other_sub),
            401,
            "Invalid client or Invalid client credentials",
        ),
        (
            "second audience that is not a string",
            signed(now, now + 600, json!([realm_issuer, 123]), sub),
            400,
            "Multiple audiences not allowed",
        ),
        (
            "nbf that is not an integer",
            key_a1.sign_rs256_jwt(&json!({
                "iss": alpha_issuer.as_str(), "sub": sub, "aud": realm_issuer,
                "jti": "live-nbf", "iat": now, "nbf": "invalid", "exp": now + 600,
            })),
            401,
            "Invalid client or Invalid client credentials",
        ),
    ];
    for (case, jwt, status, reason) in refused {
        let (got, body) = kc.present_assertion("stream-alpha", &jwt).await;
        println!("refused ({case}): {got} {body}");
        assert_eq!(
            (got, body["error_description"].as_str()),
            (status, Some(reason)),
            "{case}"
        );
    }
    let admin = kc.master_token().await;
    let (_, clients) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha",
            &admin,
            None,
        )
        .await;
    let generated_secret = clients[0]["secret"].as_str().unwrap().to_owned();
    let (status, _) = kc
        .token(
            realm,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "stream-alpha"),
                ("client_secret", &generated_secret),
            ],
        )
        .await;
    assert_eq!(status, 401, "a generated secret must not authenticate");

    // Rotation: overlap accepts both keys, retirement refuses the old one at once.
    fetcher.set_keys("alpha", &[&key_a2, &key_a1]);
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Updated
    );
    assert_eq!(
        kc.present_assertion("stream-alpha", &mint(&key_a1, &alpha))
            .await
            .0,
        200
    );
    assert_eq!(
        kc.present_assertion("stream-alpha", &mint(&key_a2, &alpha))
            .await
            .0,
        200
    );
    fetcher.set_keys("alpha", &[&key_a1, &key_a2]);
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Unchanged
    );
    fetcher.set_keys("alpha", &[&key_a2]);
    assert_eq!(
        reconcile(&alpha, Lifecycle::Active).await,
        ReconcileAction::Updated
    );
    assert_eq!(
        kc.present_assertion("stream-alpha", &mint(&key_a1, &alpha))
            .await
            .0,
        401
    );
    assert_eq!(
        kc.present_assertion("stream-alpha", &mint(&key_a2, &alpha))
            .await
            .0,
        200
    );

    // Sleeping keeps the registration; detaching removes provider and client.
    assert_eq!(
        reconcile(&alpha, Lifecycle::Sleeping).await,
        ReconcileAction::PreservedSleeping
    );
    assert_eq!(
        kc.present_assertion("stream-alpha", &mint(&key_a2, &alpha))
            .await
            .0,
        200
    );
    assert_eq!(
        reconcile(&alpha, Lifecycle::Detached).await,
        ReconcileAction::Deleted
    );
    assert!(
        !reconciler
            .adapter()
            .has_stream_client_jwks(&alpha, &alpha_issuer)
            .await
            .unwrap()
    );
    let admin = kc.master_token().await;
    let (status, _) = kc
        .admin(
            http::Method::GET,
            "/identity-provider/instances/stream-alpha",
            &admin,
            None,
        )
        .await;
    assert_eq!(status, 404);
    let (_, remaining_login) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-login",
            &admin,
            None,
        )
        .await;
    assert!(
        remaining_login.as_array().unwrap().is_empty(),
        "detached Stream must also delete stream-alpha-login"
    );
    let (_, remaining_ke) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-kernel",
            &admin,
            None,
        )
        .await;
    assert!(
        remaining_ke.as_array().unwrap().is_empty(),
        "detached Stream must also delete stream-alpha-kernel"
    );
    assert_eq!(
        kc.present_assertion("stream-alpha", &mint(&key_a2, &alpha))
            .await
            .0,
        401
    );
    assert_eq!(
        reconcile(&alpha, Lifecycle::Detached).await,
        ReconcileAction::AlreadyAbsent
    );
    assert_eq!(kc.present_assertion("stream-beta", &mint_b()).await.0, 200);

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

/// `SPEC.md` §§5.7, 5.9 (`#122`): `stream-<name>-apps` exists exactly while the Stream declares
/// applications, carries only `https://<stream>.<entry.appDomain>/oauth2/callback` and its mappers
/// (`aud: stream-<name>-kernel` only while the kernel client exists), is repaired on drift,
/// removed with the declaration or on detach, and a foreign client of that name is refused.
#[tokio::test]
async fn app_login_client_created_repaired_removed_and_foreign_refused() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-apps", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("apps-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.nordwerk.example.org";
    let app_domain = "apps.nordwerk.example.org";

    let server = MockKeycloakServer::start(
        "nordwerk-apps",
        "workspace-controller-apps",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "apps-0001");
    let sa_path = write_temp_sa_token("ws-ux2-apps", &ctrl_jwt);

    let alpha = StreamName::parse("alpha").unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    fetcher.set_keys("alpha-apps", &[&key_a]);
    fetcher.set_keys("foreign", &[&key_a]);

    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.kernel_audience = Some("nordwerk-kernel-api".to_owned());
    cfg.app_domain = Some(app_domain.to_owned());
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(cfg).unwrap(),
    );
    let reconcile = |target: StreamIdentityTarget| {
        let reconciler = &reconciler;
        async move { reconciler.reconcile_stream(&target).await }
    };
    let mapper_names = |client: &Map<String, Value>| -> BTreeSet<String> {
        client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap().to_owned())
            .collect()
    };

    // 1. Without applications no `-apps` client exists.
    reconcile(StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active))
        .await
        .unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_none()
    );

    // 2. Declared applications with the kernel: exact callback, public, and exact mappers.
    let with_apps = || {
        StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
            .with_uses_kernel(true)
            .with_applications(true)
    };
    reconcile(with_apps()).await.unwrap();
    let apps = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert_eq!(
        apps["redirectUris"],
        json!(["https://alpha.apps.nordwerk.example.org/oauth2/callback"])
    );
    assert_eq!(apps["baseUrl"], "https://alpha.apps.nordwerk.example.org/");
    assert_eq!(apps["rootUrl"], "");
    assert_eq!(apps["adminUrl"], "");
    assert_eq!(apps["publicClient"], true);
    assert_eq!(apps["directAccessGrantsEnabled"], false);
    assert_eq!(
        apps["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_APP_LOGIN
    );
    assert_eq!(
        apps["attributes"][workspace_controller::identity::ATTR_POST_LOGOUT_REDIRECT_URIS],
        "https://alpha.apps.nordwerk.example.org/oauth2/sign_in"
    );
    // Non-browser clients keep empty `baseUrl` (fail-closed against spurious return links).
    for non_browser in ["stream-alpha", "stream-alpha-login", "stream-alpha-kernel"] {
        let client = server.get_client_by_client_id(non_browser).unwrap();
        assert_eq!(
            client.get("baseUrl").and_then(Value::as_str).unwrap_or(""),
            "",
            "{non_browser} must keep empty baseUrl"
        );
    }
    assert_eq!(
        mapper_names(&apps),
        BTreeSet::from([
            MAPPER_APP_GROUPS.to_owned(),
            MAPPER_APP_HUMAN.to_owned(),
            MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE.to_owned(),
            MAPPER_APP_PREFERRED_USERNAME.to_owned(),
        ])
    );
    let groups_mapper = apps["protocolMappers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == MAPPER_APP_GROUPS)
        .unwrap()
        .clone();
    assert_eq!(groups_mapper["config"]["id.token.claim"], "true");
    assert_eq!(groups_mapper["config"]["access.token.claim"], "false");
    let preferred_username_mapper = apps["protocolMappers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == MAPPER_APP_PREFERRED_USERNAME)
        .unwrap()
        .clone();
    assert_eq!(preferred_username_mapper["protocol"], "openid-connect");
    assert_eq!(
        preferred_username_mapper["protocolMapper"],
        "oidc-usermodel-property-mapper"
    );
    assert_eq!(
        preferred_username_mapper["config"]["user.attribute"],
        "username"
    );
    assert_eq!(
        preferred_username_mapper["config"]["claim.name"],
        "preferred_username"
    );
    assert_eq!(
        preferred_username_mapper["config"]["jsonType.label"],
        "String"
    );
    assert_eq!(
        preferred_username_mapper["config"]["id.token.claim"],
        "true"
    );
    assert_eq!(
        preferred_username_mapper["config"]["access.token.claim"],
        "true"
    );
    assert_eq!(
        preferred_username_mapper["config"]["userinfo.token.claim"],
        "true"
    );
    let aud_mapper = apps["protocolMappers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE)
        .unwrap()
        .clone();
    assert_eq!(
        aud_mapper["config"]["included.custom.audience"],
        "stream-alpha-kernel"
    );
    assert_eq!(aud_mapper["config"]["id.token.claim"], "false");
    assert!(!server.metrics().saw_secret_field_in_client_write);

    // Idempotent: a second pass writes nothing.
    let before = server.metrics();
    assert_eq!(
        reconcile(with_apps()).await.unwrap().action,
        ReconcileAction::Unchanged
    );
    let after = server.metrics();
    assert_eq!(
        (
            after.admin_creates,
            after.admin_updates,
            after.mapper_creates
        ),
        (
            before.admin_creates,
            before.admin_updates,
            before.mapper_creates
        )
    );

    // 3. Drift (widened redirect URI, tampered baseUrl, widened post-logout URI, dropped mapper) is repaired.
    server.mutate_client_by_client_id("stream-alpha-apps", |c| {
        c.insert(
            "redirectUris".to_owned(),
            json!(["https://*.apps.nordwerk.example.org/*"]),
        );
        c.insert("baseUrl".to_owned(), json!("https://evil.example.invalid/"));
        c.insert("rootUrl".to_owned(), json!("https://evil.example.invalid"));
        c.get_mut("attributes")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                workspace_controller::identity::ATTR_POST_LOGOUT_REDIRECT_URIS.to_owned(),
                json!("*"),
            );
        let mappers = c
            .get_mut("protocolMappers")
            .unwrap()
            .as_array_mut()
            .unwrap();
        mappers.retain(|m| m["name"] != MAPPER_APP_HUMAN);
    });
    assert_eq!(
        reconcile(with_apps()).await.unwrap().action,
        ReconcileAction::Updated
    );
    let repaired = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert_eq!(
        repaired["redirectUris"],
        json!(["https://alpha.apps.nordwerk.example.org/oauth2/callback"])
    );
    assert_eq!(
        repaired["baseUrl"],
        "https://alpha.apps.nordwerk.example.org/"
    );
    assert_eq!(repaired["rootUrl"], "");
    assert_eq!(repaired["adminUrl"], "");
    assert_eq!(
        repaired["attributes"][workspace_controller::identity::ATTR_POST_LOGOUT_REDIRECT_URIS],
        "https://alpha.apps.nordwerk.example.org/oauth2/sign_in"
    );
    assert!(mapper_names(&repaired).contains(MAPPER_APP_HUMAN));

    // Clearing `baseUrl` alone also triggers drift repair, then stays idempotent.
    server.mutate_client_by_client_id("stream-alpha-apps", |c| {
        c.insert("baseUrl".to_owned(), json!(""));
    });
    assert_eq!(
        reconcile(with_apps()).await.unwrap().action,
        ReconcileAction::Updated
    );
    let repaired_base = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert_eq!(
        repaired_base["baseUrl"],
        "https://alpha.apps.nordwerk.example.org/"
    );
    assert_eq!(
        reconcile(with_apps()).await.unwrap().action,
        ReconcileAction::Unchanged
    );

    // Non-443 `app_entry_port` includes explicit port on `baseUrl`, `redirectUris`, and `post.logout.redirect.uris`.
    let mut port_cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    port_cfg.kernel_audience = Some("nordwerk-kernel-api".to_owned());
    port_cfg.app_domain = Some(app_domain.to_owned());
    port_cfg.app_entry_port = 8443;
    let port_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(port_cfg).unwrap(),
    );
    assert_eq!(
        port_reconciler
            .reconcile_stream(&with_apps())
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    let port_apps = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert_eq!(
        port_apps["baseUrl"],
        "https://alpha.apps.nordwerk.example.org:8443/"
    );
    assert_eq!(
        port_apps["redirectUris"],
        json!(["https://alpha.apps.nordwerk.example.org:8443/oauth2/callback"])
    );
    assert_eq!(
        port_apps["attributes"][workspace_controller::identity::ATTR_POST_LOGOUT_REDIRECT_URIS],
        "https://alpha.apps.nordwerk.example.org:8443/oauth2/sign_in"
    );
    assert_eq!(
        port_reconciler
            .reconcile_stream(&with_apps())
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    // Restore default 443 reconciler state before remaining checks.
    assert_eq!(
        reconcile(with_apps()).await.unwrap().action,
        ReconcileAction::Updated
    );

    // 4. Without the kernel the exchange audience goes away, while display/login mappers stay.
    reconcile(StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active).with_applications(true))
        .await
        .unwrap();
    let no_kernel = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert_eq!(
        mapper_names(&no_kernel),
        BTreeSet::from([
            MAPPER_APP_GROUPS.to_owned(),
            MAPPER_APP_HUMAN.to_owned(),
            MAPPER_APP_PREFERRED_USERNAME.to_owned(),
        ])
    );

    // 5. Sleeping keeps it; removing the applications removes only `-apps`.
    reconcile(
        StreamIdentityTarget::new(alpha.clone(), Lifecycle::Sleeping).with_applications(true),
    )
    .await
    .unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_some()
    );
    reconcile(StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active))
        .await
        .unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_none()
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-login")
            .is_some()
    );

    // 6. A sibling Stream `alpha-apps` keeps its workload client while `alpha` has no
    //    applications, and detaching `alpha` leaves it alone.
    let sibling = StreamName::parse("alpha-apps").unwrap();
    reconcile(StreamIdentityTarget::new(
        sibling.clone(),
        Lifecycle::Active,
    ))
    .await
    .unwrap();
    reconcile(StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active))
        .await
        .unwrap();
    assert_eq!(
        server.get_client_by_client_id("stream-alpha-apps").unwrap()["attributes"]["workspace.stream"],
        "alpha-apps"
    );
    assert_eq!(
        reconcile(with_apps()).await.unwrap_err().code(),
        "identity-ownership-conflict",
        "the sibling's workload client is never taken over as alpha's application client"
    );
    reconcile(StreamIdentityTarget::new(
        alpha.clone(),
        Lifecycle::Detached,
    ))
    .await
    .unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_some()
    );
    reconcile(StreamIdentityTarget::new(sibling, Lifecycle::Detached))
        .await
        .unwrap();

    // 7. Detach removes `-apps` with the other clients.
    reconcile(with_apps()).await.unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_some()
    );
    assert_eq!(
        reconcile(StreamIdentityTarget::new(
            alpha.clone(),
            Lifecycle::Detached
        ))
        .await
        .unwrap()
        .action,
        ReconcileAction::Deleted
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_none()
    );

    // 8. A foreign `stream-foreign-apps` is refused with no write, on upsert and on detach.
    let mut foreign = Map::new();
    foreign.insert("id".to_owned(), json!("foreign-apps-uuid"));
    foreign.insert("clientId".to_owned(), json!("stream-foreign-apps"));
    foreign.insert("publicClient".to_owned(), json!(true));
    server.insert_preexisting_client("foreign-apps-uuid", foreign);
    let foreign_stream = StreamName::parse("foreign").unwrap();
    let before = server.metrics();
    assert_eq!(
        reconcile(
            StreamIdentityTarget::new(foreign_stream.clone(), Lifecycle::Active)
                .with_applications(true)
        )
        .await
        .unwrap_err()
        .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        reconcile(StreamIdentityTarget::new(
            foreign_stream,
            Lifecycle::Detached
        ))
        .await
        .unwrap_err()
        .code(),
        "identity-ownership-conflict"
    );
    let after = server.metrics();
    assert_eq!(
        (after.admin_creates, after.admin_deletes, after.idp_creates),
        (
            before.admin_creates,
            before.admin_deletes,
            before.idp_creates
        )
    );
    assert!(server.get_client_by_client_id("stream-foreign").is_none());

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

/// `SPEC.md` §§5.7, 5.9: `stream-<name>-apps` reconciles `app-preferred-username`
/// (`oidc-usermodel-property-mapper`, `user.attribute: "username"`, `claim.name: "preferred_username"`,
/// `jsonType.label: "String"` on ID token, access token, and userinfo) while keeping
/// `defaultClientScopes: ["basic"]`, repairs missing, config-tampered, wrong-type, or duplicated
/// mapper drift idempotently, and never widens non-`-apps` clients.
#[tokio::test]
async fn app_login_client_preferred_username_mapper_and_drift_repair() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-apps-pu", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("apps-pu-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.nordwerk.example.org";
    let app_domain = "apps.nordwerk.example.org";

    let server = MockKeycloakServer::start(
        "nordwerk-apps-pu",
        "workspace-controller-apps-pu",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "apps-pu-01");
    let sa_path = write_temp_sa_token("ws-apps-pu", &ctrl_jwt);

    let alpha = StreamName::parse("alpha").unwrap();
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);

    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.kernel_audience = Some("nordwerk-kernel-api".to_owned());
    cfg.app_domain = Some(app_domain.to_owned());
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(cfg).unwrap(),
    );

    let target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_isolated_confirmation_origin(true);

    let assert_preferred_username_mapper = |client: &Map<String, Value>| {
        assert_eq!(
            client["defaultClientScopes"],
            json!([LOGIN_DEFAULT_CLIENT_SCOPE]),
            "stream-alpha-apps must stay locked to defaultClientScopes: [\"basic\"]"
        );
        let matching: Vec<&Value> = client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["name"] == MAPPER_APP_PREFERRED_USERNAME)
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "expected exactly one {MAPPER_APP_PREFERRED_USERNAME} mapper"
        );
        let mapper = matching[0];
        assert_eq!(mapper["protocol"], "openid-connect");
        assert_eq!(mapper["protocolMapper"], "oidc-usermodel-property-mapper");
        assert_eq!(mapper["config"]["user.attribute"], "username");
        assert_eq!(mapper["config"]["claim.name"], "preferred_username");
        assert_eq!(mapper["config"]["jsonType.label"], "String");
        assert_eq!(mapper["config"]["id.token.claim"], "true");
        assert_eq!(mapper["config"]["access.token.claim"], "true");
        assert_eq!(mapper["config"]["userinfo.token.claim"], "true");
    };

    // 1. Initial reconcile attaches `app-preferred-username` and is idempotent on repeat.
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Created
    );
    let apps = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert_preferred_username_mapper(&apps);

    // Non-`-apps` clients must NOT gain `app-preferred-username` (zero security-boundary widening).
    for non_apps in ["stream-alpha", "stream-alpha-login", "stream-alpha-kernel"] {
        let client = server.get_client_by_client_id(non_apps).unwrap();
        let has_pu = client
            .get("protocolMappers")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|m| {
                    m["name"] == MAPPER_APP_PREFERRED_USERNAME
                        || m["config"]["claim.name"] == "preferred_username"
                })
            });
        assert!(
            !has_pu,
            "{non_apps} must not carry preferred_username mapper"
        );
    }

    let before_idle = server.metrics();
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );
    let after_idle = server.metrics();
    assert_eq!(
        (
            after_idle.admin_updates,
            after_idle.mapper_creates,
            after_idle.mapper_updates,
            after_idle.mapper_deletes,
        ),
        (
            before_idle.admin_updates,
            before_idle.mapper_creates,
            before_idle.mapper_updates,
            before_idle.mapper_deletes,
        )
    );

    // 2. Dropping `app-preferred-username` triggers repair and returns to Unchanged.
    server.mutate_client_by_client_id("stream-alpha-apps", |c| {
        c["protocolMappers"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m["name"] != MAPPER_APP_PREFERRED_USERNAME);
    });
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Updated
    );
    assert_preferred_username_mapper(&server.get_client_by_client_id("stream-alpha-apps").unwrap());
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );

    // 3. Tampering any of the six config keys (`user.attribute`, `claim.name`, `jsonType.label`,
    //    `id.token.claim`, `access.token.claim`, `userinfo.token.claim`) triggers in-place repair
    //    and restores every field.
    for (tamper_key, tamper_val) in [
        ("user.attribute", "email"),
        ("claim.name", "sub"),
        ("jsonType.label", "boolean"),
        ("id.token.claim", "false"),
        ("access.token.claim", "false"),
        ("userinfo.token.claim", "false"),
    ] {
        server.mutate_client_by_client_id("stream-alpha-apps", |c| {
            let mapper = c["protocolMappers"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|m| m["name"] == MAPPER_APP_PREFERRED_USERNAME)
                .unwrap();
            mapper["config"]
                .as_object_mut()
                .unwrap()
                .insert(tamper_key.to_owned(), json!(tamper_val));
        });
        assert_eq!(
            reconciler.reconcile_stream(&target).await.unwrap().action,
            ReconcileAction::Updated,
            "tampering {tamper_key}={tamper_val} must trigger repair"
        );
        assert_preferred_username_mapper(
            &server.get_client_by_client_id("stream-alpha-apps").unwrap(),
        );
        assert_eq!(
            reconciler.reconcile_stream(&target).await.unwrap().action,
            ReconcileAction::Unchanged
        );
    }

    // 4. Tampering `protocolMapper` type replaces the mapper cleanly via DELETE + POST.
    server.mutate_client_by_client_id("stream-alpha-apps", |c| {
        let mapper = c["protocolMappers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|m| m["name"] == MAPPER_APP_PREFERRED_USERNAME)
            .unwrap();
        mapper.as_object_mut().unwrap().insert(
            "protocolMapper".to_owned(),
            json!("oidc-hardcoded-claim-mapper"),
        );
    });
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Updated
    );
    assert_preferred_username_mapper(&server.get_client_by_client_id("stream-alpha-apps").unwrap());
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );

    // 5. Duplicate `app-preferred-username` entries are deduplicated cleanly.
    server.mutate_client_by_client_id("stream-alpha-apps", |c| {
        let mappers = c["protocolMappers"].as_array_mut().unwrap();
        let mut dup = mappers
            .iter()
            .find(|m| m["name"] == MAPPER_APP_PREFERRED_USERNAME)
            .unwrap()
            .clone();
        dup.as_object_mut()
            .unwrap()
            .insert("id".to_owned(), json!("dup-preferred-username-id"));
        mappers.push(dup);
    });
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Updated
    );
    assert_preferred_username_mapper(&server.get_client_by_client_id("stream-alpha-apps").unwrap());
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

/// An installation without `entry.appDomain` refuses to reconcile a Stream that declares
/// applications instead of creating a client without a redirect URI (`SPEC.md` §5.9).
#[tokio::test]
async fn app_login_client_without_app_domain_fails_closed() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-apps-nd", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("apps-nd-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let server = MockKeycloakServer::start(
        "nordwerk-apps-nd",
        "workspace-controller-apps-nd",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "apps-nd-1");
    let sa_path = write_temp_sa_token("ws-ux2-apps-nd", &ctrl_jwt);
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new("streams.nordwerk.example.org").unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(
            server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
        )
        .unwrap(),
    );
    let alpha = StreamName::parse("alpha").unwrap();
    let err = reconciler
        .reconcile_stream(
            &StreamIdentityTarget::new(alpha, Lifecycle::Active).with_applications(true),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            IdentityError::InvalidConfig {
                field: "appDomain",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-apps")
            .is_none()
    );
    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

// ============================================================================
// UX-1a: MCP/CLI OAuth 2.1 Trust Tiers, Optional Scopes, Stream-Scoped
// `applicationRoles`, and Channel-Separated RFC 8693 Kernel Exchange
// ============================================================================

#[tokio::test]
async fn ux1a_mcp_clients_lifecycle_drift_repair_scopes_roles_isolation_and_removal() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-ux1a", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("ux1a-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let key_b = TestRsaKeypair::from_prime_offsets("ux1a-sibling-k1", KEY_PAIR_STREAM_B_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.nordwerk.example.org";
    let app_domain = "apps.nordwerk.example.org";
    let kernel_audience = "nordwerk-kernel-api";

    let server = MockKeycloakServer::start(
        "nordwerk-ux1a",
        "workspace-controller-ux1a",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    // OpenTofu bootstraps `/nordwerk`, `/nordwerk/alpha`, and platform roles `admin`/`gitops`/`lead`;
    // `bearbeiter` is absent so `workspace-controller` must reconcile `/nordwerk/alpha/bearbeiter`.
    server.seed_stream_realm_group_parent("nordwerk", "alpha");
    server.seed_realm_group("/forgejo");
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "ux1a-001");
    let sa_path = write_temp_sa_token("ux1a-mcp-mock", &ctrl_jwt);
    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.app_domain = Some(app_domain.to_owned());
    cfg.kernel_audience = Some(kernel_audience.to_owned());
    cfg.factory_name = Some("nordwerk".to_owned());
    cfg.lowest_data_class = DEFAULT_LOWEST_DATA_CLASS.to_owned();
    cfg.hosted_model_clearance = DEFAULT_HOSTED_MODEL_CLEARANCE.to_owned();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    fetcher.set_keys("alpha-mcp", &[&key_b]);
    fetcher.set_keys("alpha-mcp-cloud-foo", &[&key_b]);
    fetcher.set_keys("foreign", &[&key_b]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(cfg).unwrap(),
    );

    let alpha = StreamName::parse("alpha").unwrap();
    let alpha_issuer = StreamSaIssuer::for_stream(&alpha, entry_domain).unwrap();

    let full_mcp = StreamMcpRegistration {
        application_roles: vec!["admin".to_owned(), "bearbeiter".to_owned()],
        data_class: "vertraulich".to_owned(),
        allowed_scopes: vec![
            MCP_SCOPE_READ.to_owned(),
            MCP_SCOPE_DRAFT.to_owned(),
            MCP_SCOPE_UPLOAD.to_owned(),
        ],
        managed_client: Some(McpManagedClientSpec {
            enabled: true,
            subject_dn: "CN=managed-desktop.nordwerk.example.org".to_owned(),
            redirect_uris: vec![
                MCP_LOOPBACK_REDIRECT_URI.to_owned(),
                "https://desktop.nordwerk.example.org/cb".to_owned(),
            ],
        }),
        cloud_connectors: vec![
            McpCloudConnectorSpec {
                vendor: "partner".to_owned(),
                redirect_uris: vec!["https://partner.example.org/oauth/cb".to_owned()],
            },
            McpCloudConnectorSpec {
                vendor: "second".to_owned(),
                redirect_uris: vec!["https://second.example.org/oauth/cb".to_owned()],
            },
        ],
    };

    let full_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_isolated_confirmation_origin(true)
        .with_mcp(Some(full_mcp.clone()));

    let mapper_names = |client: &Map<String, Value>| -> BTreeSet<String> {
        client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let find_mapper = |client: &Map<String, Value>, name: &str| -> Value {
        client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == name)
            .unwrap_or_else(|| panic!("missing protocol mapper `{name}`"))
            .clone()
    };

    // 1. Initial reconciliation creates all MCP clients, optional scopes, Stream roles, and scope mappings.
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert!(!server.metrics().saw_secret_field_in_client_write);

    // With `isolated_confirmation_origin == true`, first-party `-apps` and `-kernel` stamp
    // `nexus_channel: "first-party"`.
    let apps_iso = server
        .get_client_by_client_id("stream-alpha-apps")
        .expect("stream-alpha-apps must exist");
    assert_eq!(
        find_mapper(&apps_iso, MAPPER_APP_CHANNEL)["config"]["claim.value"],
        CHANNEL_FIRST_PARTY
    );
    let ke_iso = server
        .get_client_by_client_id("stream-alpha-kernel")
        .expect("stream-alpha-kernel must exist");
    assert_eq!(
        find_mapper(&ke_iso, MAPPER_KERNEL_CHANNEL)["config"]["claim.value"],
        CHANNEL_FIRST_PARTY
    );

    // Public loopback MCP client (`stream-alpha-mcp`).
    let pub_mcp = server
        .get_client_by_client_id("stream-alpha-mcp")
        .expect("stream-alpha-mcp must exist");
    assert_eq!(pub_mcp["publicClient"], true);
    assert_eq!(pub_mcp["standardFlowEnabled"], true);
    assert_eq!(pub_mcp["directAccessGrantsEnabled"], false);
    assert_eq!(pub_mcp["fullScopeAllowed"], false);
    assert_eq!(pub_mcp["redirectUris"], json!([MCP_LOOPBACK_REDIRECT_URI]));
    assert_eq!(
        pub_mcp["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_MCP_PUBLIC
    );
    assert_eq!(
        pub_mcp["attributes"][ATTR_PKCE_CODE_CHALLENGE_METHOD],
        LOGIN_PKCE_METHOD
    );
    assert_eq!(
        pub_mcp["defaultClientScopes"],
        json!([LOGIN_DEFAULT_CLIENT_SCOPE])
    );
    assert_eq!(
        pub_mcp["optionalClientScopes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([MCP_SCOPE_READ, MCP_SCOPE_DRAFT, MCP_SCOPE_UPLOAD])
    );
    assert_eq!(
        mapper_names(&pub_mcp),
        BTreeSet::from([
            MAPPER_MCP_APPLICATION_ROLES.to_owned(),
            MAPPER_MCP_CHANNEL.to_owned(),
            MAPPER_MCP_DESTINATION_CLEARANCE.to_owned(),
            MAPPER_MCP_HUMAN.to_owned(),
            MAPPER_MCP_KERNEL_EXCHANGE_AUDIENCE.to_owned(),
            MAPPER_MCP_RESOURCE_AUDIENCE.to_owned(),
            MAPPER_MCP_TRUST_TIER.to_owned(),
        ])
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_CHANNEL)["config"]["claim.value"],
        CHANNEL_MCP_PUBLIC
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_TRUST_TIER)["config"]["claim.value"],
        TRUST_TIER_PUBLIC_LOOPBACK
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_DESTINATION_CLEARANCE)["config"]["claim.value"],
        DEFAULT_LOWEST_DATA_CLASS
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_RESOURCE_AUDIENCE)["config"]["included.custom.audience"],
        "https://alpha-mcp.apps.nordwerk.example.org/mcp"
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_KERNEL_EXCHANGE_AUDIENCE)["config"]["included.custom.audience"],
        "stream-alpha-mcp-kernel"
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_APPLICATION_ROLES)["protocolMapper"],
        "oidc-group-membership-mapper"
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_APPLICATION_ROLES)["config"]["claim.name"],
        "applicationRoles"
    );
    assert_eq!(
        find_mapper(&pub_mcp, MAPPER_MCP_APPLICATION_ROLES)["config"]["full.path"],
        "true"
    );

    // Managed corporate client-x509 MCP client (`stream-alpha-mcp-managed`, Phase-1 exact DN,
    // non-regex comparison, no RFC 8705 §3 `cnf` binding so RFC 8693 exchange succeeds).
    let managed = server
        .get_client_by_client_id("stream-alpha-mcp-managed")
        .expect("stream-alpha-mcp-managed must exist");
    assert_eq!(managed["publicClient"], false);
    assert_eq!(managed["clientAuthenticatorType"], CLIENT_AUTH_X509);
    assert_eq!(
        managed["attributes"][ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS],
        "false"
    );
    assert_eq!(
        managed["attributes"][ATTR_X509_SUBJECTDN],
        "CN=managed-desktop.nordwerk.example.org"
    );
    assert_eq!(managed["attributes"][ATTR_X509_ALLOW_REGEX], "false");
    assert_eq!(
        managed["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_MCP_MANAGED
    );
    assert_eq!(
        find_mapper(&managed, MAPPER_MCP_CHANNEL)["config"]["claim.value"],
        CHANNEL_MCP_MANAGED
    );
    assert_eq!(
        find_mapper(&managed, MAPPER_MCP_TRUST_TIER)["config"]["claim.value"],
        TRUST_TIER_MANAGED_MTLS
    );
    assert_eq!(
        find_mapper(&managed, MAPPER_MCP_DESTINATION_CLEARANCE)["config"]["claim.value"],
        "vertraulich"
    );

    // Cloud connector clients (`stream-alpha-mcp-cloud-partner` and `...-second`).
    for (vendor, uri) in [
        ("partner", "https://partner.example.org/oauth/cb"),
        ("second", "https://second.example.org/oauth/cb"),
    ] {
        let cc = server
            .get_client_by_client_id(&format!("stream-alpha-mcp-cloud-{vendor}"))
            .unwrap_or_else(|| panic!("missing cloud client for {vendor}"));
        assert_eq!(cc["publicClient"], true);
        assert_eq!(cc["redirectUris"], json!([uri]));
        assert_eq!(
            cc["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
            CLIENT_ROLE_MCP_CLOUD
        );
        assert_eq!(
            find_mapper(&cc, MAPPER_MCP_CHANNEL)["config"]["claim.value"],
            CHANNEL_MCP_CLOUD
        );
        assert_eq!(
            find_mapper(&cc, MAPPER_MCP_TRUST_TIER)["config"]["claim.value"],
            TRUST_TIER_CLOUD_CONNECTOR
        );
        assert_eq!(
            find_mapper(&cc, MAPPER_MCP_DESTINATION_CLEARANCE)["config"]["claim.value"],
            DEFAULT_HOSTED_MODEL_CLEARANCE
        );
    }

    // Dedicated MCP kernel-exchange client (`stream-alpha-mcp-kernel`):
    // carries canonical Realm Group `roles`, `aud`, `nexus_channel: "mcp"`, and `human: true`
    // (mirroring `stream-alpha-kernel`, unified onto canonical `/{factory}/{stream}/{role}` groups).
    let mcp_ke = server
        .get_client_by_client_id("stream-alpha-mcp-kernel")
        .expect("stream-alpha-mcp-kernel must exist");
    assert_eq!(mcp_ke["publicClient"], false);
    assert_eq!(mcp_ke["serviceAccountsEnabled"], false);
    assert_eq!(mcp_ke["clientAuthenticatorType"], "federated-jwt");
    assert_eq!(
        mcp_ke["attributes"]["jwt.credential.sub"],
        STREAM_MCP_EXCHANGE_SUBJECT
    );
    assert_eq!(
        mcp_ke["attributes"][ATTR_STANDARD_TOKEN_EXCHANGE_ENABLED],
        "true"
    );
    assert_eq!(
        mcp_ke["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_MCP_KERNEL_EXCHANGE
    );
    assert_eq!(
        mapper_names(&mcp_ke),
        BTreeSet::from([
            MAPPER_MCP_KERNEL_AUDIENCE.to_owned(),
            MAPPER_MCP_KERNEL_CHANNEL.to_owned(),
            MAPPER_MCP_KERNEL_HUMAN.to_owned(),
            MAPPER_MCP_KERNEL_ROLES.to_owned(),
        ])
    );
    assert_eq!(
        find_mapper(&mcp_ke, MAPPER_MCP_KERNEL_CHANNEL)["config"]["claim.value"],
        CHANNEL_MCP
    );
    assert_eq!(
        find_mapper(&mcp_ke, MAPPER_MCP_KERNEL_AUDIENCE)["config"]["included.custom.audience"],
        kernel_audience
    );
    let scoped_roles_mapper = find_mapper(&mcp_ke, MAPPER_MCP_KERNEL_ROLES);
    assert_eq!(
        scoped_roles_mapper["protocolMapper"],
        "oidc-group-membership-mapper"
    );
    assert_eq!(scoped_roles_mapper["config"]["full.path"], "true");
    assert_eq!(scoped_roles_mapper["config"]["claim.name"], "roles");

    // Realm-level MCP client scopes carry `display.on.consent.screen: "false"`,
    // `include.in.token.scope: "true"`, and zero protocol mappers.
    {
        let st = server.state.lock().unwrap();
        for scope_name in [MCP_SCOPE_READ, MCP_SCOPE_DRAFT, MCP_SCOPE_UPLOAD] {
            let scope = st
                .realm_scopes
                .iter()
                .find(|s| s.get("name").and_then(Value::as_str) == Some(scope_name))
                .unwrap_or_else(|| panic!("missing realm scope {scope_name}"));
            assert_eq!(scope["protocol"], "openid-connect");
            assert_eq!(scope["attributes"]["include.in.token.scope"], "true");
            assert_eq!(scope["attributes"]["display.on.consent.screen"], "false");
            assert_eq!(scope["protocolMappers"], json!([]));
        }
    }

    // Canonical Realm Groups reconciled declaratively (`bearbeiter` created; platform `admin`
    // untouched; ZERO duplicate `stream-alpha` client roles or client-role `scope-mappings`, #209).
    assert_eq!(
        server.get_child_group_names("nordwerk", "alpha"),
        BTreeSet::from([
            "admin".to_owned(),
            "bearbeiter".to_owned(),
            "gitops".to_owned(),
            "lead".to_owned(),
        ])
    );
    assert_eq!(
        server.metrics().group_creates,
        1,
        "controller must create only non-platform group `bearbeiter`, never OpenTofu bootstrap roles"
    );
    assert!(
        server.get_client_role_names("stream-alpha").is_empty(),
        "duplicate stream-alpha client roles must stay retired (#209)"
    );
    for cid in [
        "stream-alpha-mcp",
        "stream-alpha-mcp-managed",
        "stream-alpha-mcp-cloud-partner",
        "stream-alpha-mcp-cloud-second",
        "stream-alpha-mcp-kernel",
    ] {
        assert!(
            server
                .get_scope_mapping_role_names(cid, "stream-alpha")
                .is_empty(),
            "legacy client-role scope-mappings must be absent for {cid}"
        );
    }

    // 2. Second reconciliation pass is strictly idempotent (`Unchanged`, zero admin writes).
    let before = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    let after = server.metrics();
    assert_eq!(
        (
            after.admin_creates,
            after.admin_updates,
            after.admin_deletes,
            after.mapper_creates,
            after.mapper_updates,
            after.mapper_deletes,
            after.scope_adds,
            after.scope_deletes,
            after.group_creates,
        ),
        (
            before.admin_creates,
            before.admin_updates,
            before.admin_deletes,
            before.mapper_creates,
            before.mapper_updates,
            before.mapper_deletes,
            before.scope_adds,
            before.scope_deletes,
            before.group_creates,
        )
    );

    // 2b. Drift repair on `stream-alpha-mcp-managed` X.509 attributes AND realm MCP client scope
    //     attributes / stray protocol mappers, plus fail-closed refusal if an MCP scope is
    //     promoted to realm-default client scopes!
    server.mutate_client_by_client_id("stream-alpha-mcp-managed", |c| {
        let attrs = c["attributes"].as_object_mut().unwrap();
        attrs.insert(
            ATTR_X509_ALLOW_REGEX.to_owned(),
            Value::String("true".to_owned()),
        );
        attrs.insert(
            ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS.to_owned(),
            Value::String("true".to_owned()),
        );
    });
    {
        let mut st = server.state.lock().unwrap();
        let read_scope = st
            .realm_scopes
            .iter_mut()
            .find(|s| s.get("name").and_then(Value::as_str) == Some(MCP_SCOPE_READ))
            .unwrap();
        read_scope["attributes"]["include.in.token.scope"] = Value::String("false".to_owned());
        read_scope["attributes"]["display.on.consent.screen"] = Value::String("true".to_owned());
        read_scope["protocolMappers"] = json!([{
            "id": "rogue-scope-mapper-1",
            "name": "rogue-groups",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-group-membership-mapper",
            "config": {"claim.name": "groups", "access.token.claim": "true"},
        }]);
    }
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    let repaired_managed = server
        .get_client_by_client_id("stream-alpha-mcp-managed")
        .unwrap();
    assert_eq!(
        repaired_managed["attributes"][ATTR_X509_ALLOW_REGEX],
        "false"
    );
    assert_eq!(
        repaired_managed["attributes"][ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS],
        "false"
    );
    {
        let st = server.state.lock().unwrap();
        let read_scope = st
            .realm_scopes
            .iter()
            .find(|s| s.get("name").and_then(Value::as_str) == Some(MCP_SCOPE_READ))
            .unwrap();
        assert_eq!(read_scope["attributes"]["include.in.token.scope"], "true");
        assert_eq!(
            read_scope["attributes"]["display.on.consent.screen"],
            "false"
        );
        assert_eq!(read_scope["protocolMappers"], json!([]));
    }
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    // SF-2: Deleting `tls.client.certificate.bound.access.tokens` completely must trigger drift
    // repair back to explicit `"false"`.
    server.mutate_client_by_client_id("stream-alpha-mcp-managed", |c| {
        c["attributes"]
            .as_object_mut()
            .unwrap()
            .remove(ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS);
    });
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert_eq!(
        server
            .get_client_by_client_id("stream-alpha-mcp-managed")
            .unwrap()["attributes"][ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS],
        "false"
    );
    // Promoting an MCP scope into realm default-default-client-scopes MUST fail closed!
    server
        .state
        .lock()
        .unwrap()
        .default_realm_scopes
        .push(MCP_SCOPE_READ.to_owned());
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    server
        .state
        .lock()
        .unwrap()
        .default_realm_scopes
        .retain(|s| s != MCP_SCOPE_READ);

    // 3. Narrowing allowedScopes, removing a cloud connector (`second`), dropping `bearbeiter`,
    //    and rotating `subjectDn` repairs/prunes everything cleanly.
    let narrowed_mcp = StreamMcpRegistration {
        application_roles: vec!["admin".to_owned()],
        data_class: "vertraulich".to_owned(),
        allowed_scopes: vec![MCP_SCOPE_READ.to_owned()],
        managed_client: Some(McpManagedClientSpec {
            enabled: true,
            subject_dn: "CN=managed-desktop-v2.nordwerk.example.org".to_owned(),
            redirect_uris: vec![MCP_LOOPBACK_REDIRECT_URI.to_owned()],
        }),
        cloud_connectors: vec![McpCloudConnectorSpec {
            vendor: "partner".to_owned(),
            redirect_uris: vec!["https://partner.example.org/oauth/cb".to_owned()],
        }],
    };
    let narrowed_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_isolated_confirmation_origin(true)
        .with_mcp(Some(narrowed_mcp));
    assert_eq!(
        reconciler
            .reconcile_stream(&narrowed_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-mcp-cloud-second")
            .is_none(),
        "removed cloud connector must be deleted"
    );
    assert_eq!(
        server.get_client_by_client_id("stream-alpha-mcp").unwrap()["optionalClientScopes"],
        json!([MCP_SCOPE_READ])
    );
    assert_eq!(
        server
            .get_client_by_client_id("stream-alpha-mcp-managed")
            .unwrap()["attributes"][ATTR_X509_SUBJECTDN],
        "CN=managed-desktop-v2.nordwerk.example.org"
    );
    // D-12 (#218): FGAP v2 desired-set pruning cleanly removes stale non-B3A/non-B4 leaf group
    // `bearbeiter` when narrowed out of `application_roles`, while preserving protected platform /
    // B4 groups (`admin`, `gitops`, `lead`) and legacy client roles / scope-mappings stay empty.
    assert!(
        !server
            .get_child_group_names("nordwerk", "alpha")
            .contains("bearbeiter"),
        "D-12 desired-set pruning must remove stale non-B3A/non-B4 leaf group `bearbeiter`"
    );
    for protected in ["admin", "gitops", "lead"] {
        assert!(
            server
                .get_child_group_names("nordwerk", "alpha")
                .contains(protected),
            "protected platform/B4 group `{protected}` must never be pruned"
        );
    }
    assert!(server.get_client_role_names("stream-alpha").is_empty());
    assert!(
        server
            .get_scope_mapping_role_names("stream-alpha-mcp", "stream-alpha")
            .is_empty()
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&narrowed_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    // SF-1: Even when `narrowed_target` only requests `nexus:mcp:read`, promoting ANY reserved
    // MCP scope (such as `nexus:upload`) into realm defaults MUST still fail closed!
    server
        .state
        .lock()
        .unwrap()
        .default_realm_scopes
        .push(MCP_SCOPE_UPLOAD.to_owned());
    assert_eq!(
        reconciler
            .reconcile_stream(&narrowed_target)
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    server
        .state
        .lock()
        .unwrap()
        .default_realm_scopes
        .retain(|s| s != MCP_SCOPE_UPLOAD);

    // 4. Removing `mcp` (and disabling `isolated_confirmation_origin`) deletes ALL MCP clients,
    //    prunes stale `stream-alpha` client roles (MF-7), and drops `nexus_channel` from
    //    `stream-alpha-apps` + `stream-alpha-kernel` (MF-3a), while preserving workload/login/apps/kernel.
    let no_mcp_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true);
    assert_eq!(
        reconciler
            .reconcile_stream(&no_mcp_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    for removed in [
        "stream-alpha-mcp",
        "stream-alpha-mcp-managed",
        "stream-alpha-mcp-cloud-partner",
        "stream-alpha-mcp-kernel",
    ] {
        assert!(
            server.get_client_by_client_id(removed).is_none(),
            "{removed} must be deleted when stream.mcp is removed"
        );
    }
    assert!(
        server.get_client_role_names("stream-alpha").is_empty(),
        "stale client roles on stream-alpha must be pruned when stream.mcp is removed"
    );
    assert!(server.get_client_by_client_id("stream-alpha").is_some());
    let apps_unisolated = server
        .get_client_by_client_id("stream-alpha-apps")
        .expect("stream-alpha-apps must survive mcp removal");
    assert!(
        !mapper_names(&apps_unisolated).contains(MAPPER_APP_CHANNEL),
        "unisolated stream-alpha-apps must not carry MAPPER_APP_CHANNEL"
    );
    let ke_unisolated = server
        .get_client_by_client_id("stream-alpha-kernel")
        .expect("stream-alpha-kernel must survive mcp removal");
    assert!(
        !mapper_names(&ke_unisolated).contains(MAPPER_KERNEL_CHANNEL),
        "unisolated stream-alpha-kernel must not carry MAPPER_KERNEL_CHANNEL"
    );

    // 4b. SF-4: Toggling `isolatedConfirmationOrigin` `false -> true -> false` on the SAME active
    //     Stream triggers `send_access_changes` in BOTH directions and adds/removes
    //     `nexus_channel: "first-party"` on BOTH `-apps` and `-kernel`.
    let wake_iso_source = StaticStreamSource::default();
    let base_no_iso = no_mcp_target.clone().with_access_revision("rv-iso-1");
    wake_iso_source.set(vec![base_no_iso.clone()]);
    let seen_iso = seed_access(&wake_iso_source).await;
    let (iso_tx, mut iso_rx) = mpsc::channel(8);
    let (iso_cancel_tx, mut iso_cancel_rx) = watch::channel(false);
    let iso_poller = tokio::spawn({
        let src = wake_iso_source.clone();
        async move {
            send_access_changes(
                &src,
                &iso_tx,
                Duration::from_millis(20),
                seen_iso,
                &mut iso_cancel_rx,
            )
            .await;
        }
    });
    let with_iso = base_no_iso.clone().with_isolated_confirmation_origin(true);
    wake_iso_source.set(vec![with_iso.clone()]);
    assert_eq!(
        next_trigger(&mut iso_rx).await,
        Some(IdentityTrigger::Stream(Box::new(with_iso.clone())))
    );
    assert_eq!(
        reconciler.reconcile_stream(&with_iso).await.unwrap().action,
        ReconcileAction::Updated
    );
    assert_eq!(
        find_mapper(
            &server.get_client_by_client_id("stream-alpha-apps").unwrap(),
            MAPPER_APP_CHANNEL
        )["config"]["claim.value"],
        CHANNEL_FIRST_PARTY
    );
    assert_eq!(
        find_mapper(
            &server
                .get_client_by_client_id("stream-alpha-kernel")
                .unwrap(),
            MAPPER_KERNEL_CHANNEL
        )["config"]["claim.value"],
        CHANNEL_FIRST_PARTY
    );
    wake_iso_source.set(vec![base_no_iso.clone()]);
    assert_eq!(
        next_trigger(&mut iso_rx).await,
        Some(IdentityTrigger::Stream(Box::new(base_no_iso.clone())))
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&base_no_iso)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert!(
        !mapper_names(&server.get_client_by_client_id("stream-alpha-apps").unwrap())
            .contains(MAPPER_APP_CHANNEL)
    );
    assert!(
        !mapper_names(
            &server
                .get_client_by_client_id("stream-alpha-kernel")
                .unwrap()
        )
        .contains(MAPPER_KERNEL_CHANNEL)
    );
    let _ = iso_cancel_tx.send(true);
    let _ = iso_poller.await;

    // 5. MF-1: Valid sibling Streams `alpha-mcp` (`usesKernel: true` -> owns `stream-alpha-mcp` AND
    //    `stream-alpha-mcp-kernel`) and `alpha-mcp-cloud-foo` (owns `stream-alpha-mcp-cloud-foo` AND
    //    `stream-alpha-mcp-cloud-foo-login`) coexist cleanly with `alpha` (`mcp: None`) on both
    //    Active reconciliation AND Detach, while `alpha` with `mcp: Some(...)` still fails closed!
    let sibling_mcp = StreamName::parse("alpha-mcp").unwrap();
    let sibling_cloud = StreamName::parse("alpha-mcp-cloud-foo").unwrap();
    reconciler
        .reconcile_stream(
            &StreamIdentityTarget::new(sibling_mcp.clone(), Lifecycle::Active)
                .with_uses_kernel(true),
        )
        .await
        .unwrap();
    reconciler
        .reconcile_stream(&StreamIdentityTarget::new(
            sibling_cloud.clone(),
            Lifecycle::Active,
        ))
        .await
        .unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-alpha-mcp-kernel")
            .is_some()
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-mcp-cloud-foo-login")
            .is_some()
    );
    // Reconciling `alpha` WITHOUT `mcp` must succeed cleanly (`Unchanged`) despite sibling
    // `stream-alpha-mcp-kernel` (`client-role: kernel-exchange`) and
    // `stream-alpha-mcp-cloud-foo-login` (`client-role: human-login`)!
    assert_eq!(
        reconciler
            .reconcile_stream(&no_mcp_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    // Trying to enable `mcp` on `alpha` while `alpha-mcp` exists MUST fail closed!
    assert_eq!(
        reconciler
            .reconcile_stream(&full_target)
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    // Detaching `alpha` succeeds cleanly and leaves BOTH siblings' clients completely untouched!
    reconciler
        .reconcile_stream(&StreamIdentityTarget::new(
            alpha.clone(),
            Lifecycle::Detached,
        ))
        .await
        .unwrap();
    assert!(server.get_client_by_client_id("stream-alpha-mcp").is_some());
    assert!(
        server
            .get_client_by_client_id("stream-alpha-mcp-kernel")
            .is_some()
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-mcp-cloud-foo")
            .is_some()
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-mcp-cloud-foo-login")
            .is_some()
    );
    reconciler
        .reconcile_stream(&StreamIdentityTarget::new(sibling_mcp, Lifecycle::Detached))
        .await
        .unwrap();
    reconciler
        .reconcile_stream(&StreamIdentityTarget::new(
            sibling_cloud,
            Lifecycle::Detached,
        ))
        .await
        .unwrap();

    // 6. Recreating `full_target` and then detaching removes ALL MCP clients and leaves zero remaining registrations.
    reconciler.reconcile_stream(&full_target).await.unwrap();
    assert!(
        reconciler
            .adapter()
            .find_remaining_stream_registration(&alpha, &alpha_issuer)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert_eq!(
        reconciler
            .adapter()
            .find_remaining_stream_registration(&alpha, &alpha_issuer)
            .await
            .unwrap(),
        None
    );

    // 7. Foreign unmanaged `stream-foreign-mcp` fails closed with zero writes on upsert AND detach.
    let mut foreign = Map::new();
    foreign.insert("id".to_owned(), json!("foreign-mcp-uuid"));
    foreign.insert("clientId".to_owned(), json!("stream-foreign-mcp"));
    foreign.insert("publicClient".to_owned(), json!(true));
    server.insert_preexisting_client("foreign-mcp-uuid", foreign);
    let foreign_stream = StreamName::parse("foreign").unwrap();
    let before_f = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(
                &StreamIdentityTarget::new(foreign_stream.clone(), Lifecycle::Active)
                    .with_mcp(Some(full_mcp))
            )
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                foreign_stream,
                Lifecycle::Detached
            ))
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict"
    );
    let after_f = server.metrics();
    assert_eq!(
        (
            after_f.admin_creates,
            after_f.admin_deletes,
            after_f.idp_creates
        ),
        (
            before_f.admin_creates,
            before_f.admin_deletes,
            before_f.idp_creates
        )
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn ux1a_mcp_without_app_domain_fails_closed() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-mcp-nd", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("mcp-nd-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let server = MockKeycloakServer::start(
        "nordwerk-mcp-nd",
        "workspace-controller-mcp-nd",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "mcp-nd-1");
    let sa_path = write_temp_sa_token("ux1a-mcp-nd", &ctrl_jwt);
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new("streams.nordwerk.example.org").unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(
            server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default()),
        )
        .unwrap(),
    );
    let alpha = StreamName::parse("alpha").unwrap();
    let mcp = StreamMcpRegistration {
        application_roles: vec!["admin".to_owned()],
        data_class: "normal".to_owned(),
        allowed_scopes: vec![MCP_SCOPE_READ.to_owned()],
        managed_client: None,
        cloud_connectors: Vec::new(),
    };
    let err = reconciler
        .reconcile_stream(
            &StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
                .with_mcp(Some(mcp.clone())),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            IdentityError::InvalidConfig {
                field: "appDomain",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(server.get_client_by_client_id("stream-alpha-mcp").is_none());

    // MF-2: `core.kernelAudience` matching a Stream's derived MCP resource URI MUST fail closed!
    let mut coll_cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    coll_cfg.app_domain = Some("apps.nordwerk.example.org".to_owned());
    coll_cfg.kernel_audience = Some("https://alpha-mcp.apps.nordwerk.example.org/mcp".to_owned());
    let fetcher2 = MapJwksFetcher::default();
    fetcher2.set_keys("alpha", &[&key_a]);
    let coll_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new("streams.nordwerk.example.org").unwrap(),
        fetcher2,
        KeycloakIdentityAdapter::new(coll_cfg).unwrap(),
    );
    let err_ka = coll_reconciler
        .reconcile_stream(
            &StreamIdentityTarget::new(alpha, Lifecycle::Active)
                .with_uses_kernel(true)
                .with_mcp(Some(mcp)),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_ka,
            IdentityError::InvalidConfig {
                field: "kernelAudience",
                ..
            }
        ),
        "{err_ka:?}"
    );
    assert!(server.get_client_by_client_id("stream-alpha-mcp").is_none());
    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[test]
fn ux1a_runtime_config_wires_mcp_exchange_subject_and_clearances_fail_closed() {
    let base_env =
        |extra: &[(&'static str, &'static str)]| -> BTreeMap<&'static str, &'static str> {
            let mut map = BTreeMap::from([
                (
                    "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL",
                    "https://sso.nordwerk.example.org/admin/realms/nordwerk",
                ),
                (
                    "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
                    "https://sso.nordwerk.example.org/realms/nordwerk",
                ),
                (
                    "WORKSPACE_CONTROLLER_LABEL_PREFIX",
                    "ws.nordwerk.example.org",
                ),
                (
                    "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
                    "streams.nordwerk.example.org",
                ),
                (
                    "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
                    "workspace-controller",
                ),
                (
                    "WORKSPACE_CONTROLLER_APP_DOMAIN",
                    "apps.nordwerk.example.org",
                ),
            ]);
            for &(k, v) in extra {
                map.insert(k, v);
            }
            map
        };

    let ctrl_cfg = ControllerConfig {
        namespace: DnsLabel::parse("ws-ctrl", "namespace").unwrap(),
        lease_name: DnsLabel::parse("ws-lease", "leaseName").unwrap(),
        holder_identity: "ux1a-test-replica".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 1,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint: None,
        otel_service_name: "ux1a-test".to_owned(),
        otel_headers: Redacted::new(Vec::new()),
        installation_name: Some(DnsLabel::parse("ux1a-inst", "installationName").unwrap()),
        webhook_hmac_secret: None,
    };

    // Valid full env with kernel audience, distinct mcpExchangeSubject, and custom clearances.
    let ok_env = base_env(&[
        ("WORKSPACE_CONTROLLER_KERNEL_AUDIENCE", "nordwerk-kernel"),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT",
            "system:serviceaccount:mcp-gw:mcp-exchange",
        ),
        ("WORKSPACE_CONTROLLER_LOWEST_DATA_CLASS", "public"),
        ("WORKSPACE_CONTROLLER_HOSTED_MODEL_CLEARANCE", "internal"),
        ("WORKSPACE_CONTROLLER_FACTORY_NAME", "nordwerk"),
        (
            "WORKSPACE_CONTROLLER_GROUP_SCHEME",
            "/org/{factory}/ws/{stream}/role/{role}",
        ),
    ]);
    let cfg = IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        ok_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap()
    .expect("identity runtime config must be enabled");
    assert_eq!(
        cfg.keycloak().mcp_exchange_subject,
        "system:serviceaccount:mcp-gw:mcp-exchange"
    );
    assert_eq!(cfg.keycloak().lowest_data_class, "public");
    assert_eq!(cfg.keycloak().hosted_model_clearance, "internal");
    assert_eq!(cfg.keycloak().factory_name.as_deref(), Some("nordwerk"));
    assert_eq!(
        cfg.keycloak().group_scheme,
        "/org/{factory}/ws/{stream}/role/{role}"
    );
    assert!(
        cfg.keycloak().reconcile_realm_groups,
        "canonical Realm Group reconciliation must default to enabled"
    );

    // Explicit `WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS=false` disables group writes;
    // any non-boolean value fails closed.
    let disabled_groups_env =
        base_env(&[("WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS", "false")]);
    let disabled_cfg = IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        disabled_groups_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap()
    .expect("identity runtime config must be enabled");
    assert!(!disabled_cfg.keycloak().reconcile_realm_groups);

    let bad_groups_flag_env =
        base_env(&[("WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS", "maybe")]);
    let err_groups_flag = IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        bad_groups_flag_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap_err();
    assert!(matches!(
        err_groups_flag,
        IdentityError::InvalidConfig {
            field: "reconcileRealmGroups",
            ..
        }
    ));

    // Invalid WORKSPACE_CONTROLLER_GROUP_SCHEME fails closed.
    let bad_scheme_env = base_env(&[("WORKSPACE_CONTROLLER_GROUP_SCHEME", "/{factory}/{stream}")]);
    let err_scheme = IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        bad_scheme_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap_err();
    assert!(matches!(
        err_scheme,
        IdentityError::InvalidConfig {
            field: "groupScheme",
            ..
        }
    ));

    // Setting mcpExchangeSubject without KERNEL_AUDIENCE fails closed.
    let no_ka_env = base_env(&[(
        "WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT",
        "system:serviceaccount:mcp-gw:mcp-exchange",
    )]);
    let err_no_ka = IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        no_ka_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap_err();
    assert!(matches!(
        err_no_ka,
        IdentityError::InvalidConfig {
            field: "mcpExchangeSubject",
            ..
        }
    ));

    // Colliding mcpExchangeSubject with kernelExchangeSubject fails closed.
    let colliding_env = base_env(&[
        ("WORKSPACE_CONTROLLER_KERNEL_AUDIENCE", "nordwerk-kernel"),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT",
            STREAM_KERNEL_EXCHANGE_SUBJECT,
        ),
    ]);
    let err_coll = IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        colliding_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap_err();
    assert!(matches!(
        err_coll,
        IdentityError::InvalidConfig {
            field: "mcpExchangeSubject",
            ..
        }
    ));
}

#[tokio::test]
async fn canonical_realm_groups_reconcile_web_only_fgap_v2_409_idempotency_and_denylist() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-grp-1", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("grp-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let key_b = TestRsaKeypair::from_prime_offsets("grp-beta-k1", KEY_PAIR_STREAM_B_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.werkhof.example.org";
    let app_domain = "apps.werkhof.example.org";

    let server = MockKeycloakServer::start(
        "werkhof-groups",
        "workspace-controller-groups",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    // Simulate exact Keycloak 26.8.2 FGAP v2 behavior: `GET /groups/{ebene2}/children` returns
    // `200 []` (non-cascading `view`), while duplicate `POST /children` returns `409 Conflict`.
    server.set_fgap_v2_hide_children(true);
    server.seed_stream_realm_group_parent("werkhof", "alpha");
    server.seed_realm_group("/forgejo");

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "grp-001");
    let sa_path = write_temp_sa_token("ws-groups-mock", &ctrl_jwt);
    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.app_domain = Some(app_domain.to_owned());
    cfg.factory_name = Some("werkhof".to_owned());
    cfg.group_scheme = CANONICAL_REALM_GROUP_SCHEME.to_owned();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    fetcher.set_keys("beta", &[&key_b]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(cfg.clone()).unwrap(),
    );

    // 1. Web-only Stream (`applications: true`, `mcp: None`) with platform + enterprise roles:
    //    controller creates ONLY non-platform groups (`analyst`, `reviewer`) and leaves
    //    OpenTofu-owned `admin`/`gitops`/`lead` untouched.
    let alpha = StreamName::parse("alpha").unwrap();
    let web_only_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_applications(true)
        .with_application_roles(vec![
            "admin".to_owned(),
            "analyst".to_owned(),
            "gitops".to_owned(),
            "lead".to_owned(),
            "reviewer".to_owned(),
        ]);
    assert_eq!(
        reconciler
            .reconcile_stream(&web_only_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert_eq!(
        server.get_child_group_names("werkhof", "alpha"),
        BTreeSet::from([
            "admin".to_owned(),
            "analyst".to_owned(),
            "gitops".to_owned(),
            "lead".to_owned(),
            "reviewer".to_owned(),
        ])
    );
    assert_eq!(
        server.metrics().group_creates,
        2,
        "only non-platform enterprise roles (`analyst`, `reviewer`) may be created"
    );

    // 2. Second pass under FGAP v2 (`GET /children -> []`, `POST -> 409 Conflict`) MUST be
    //    strictly idempotent (`ReconcileAction::Unchanged`, zero new creations).
    assert_eq!(
        reconciler
            .reconcile_stream(&web_only_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    assert_eq!(server.metrics().group_creates, 2);

    // 3. Defense-in-depth client-side denylist refuses `/forgejo`, `realm-management`, and
    //    free-string traversal paths BEFORE any Keycloak `/groups` HTTP call!
    let lookups_before_deny = server.metrics().group_lookups;
    let creates_before_deny = server.metrics().group_creates;
    for forbidden_role in ["forgejo", "realm-management"] {
        let bad_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
            .with_applications(true)
            .with_application_roles(vec!["admin".to_owned(), forbidden_role.to_owned()]);
        let err = reconciler.reconcile_stream(&bad_target).await.unwrap_err();
        assert_eq!(
            err.code(),
            "identity-forbidden-realm-group",
            "forbidden role {forbidden_role:?} must fail closed"
        );
        assert_eq!(err.class(), ErrorClass::Invalid);
    }
    for traversal_role in ["../forgejo", "/werkhof/alpha/analyst", "role/nested"] {
        let bad_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
            .with_applications(true)
            .with_application_roles(vec!["admin".to_owned(), traversal_role.to_owned()]);
        let err = reconciler.reconcile_stream(&bad_target).await.unwrap_err();
        assert_eq!(
            err.code(),
            "identity-config-invalid",
            "free-string path {traversal_role:?} must fail closed"
        );
        assert_eq!(err.class(), ErrorClass::Invalid);
    }
    assert_eq!(server.metrics().group_lookups, lookups_before_deny);
    assert_eq!(server.metrics().group_creates, creates_before_deny);

    // 4. Missing Stream parent group (404 while installation base bootstraps a new Stream) MUST
    //    NOT block IdP JWKS registration/rotation (P1-1), while still returning retryable 404!
    let beta = StreamName::parse("beta").unwrap();
    let beta_target = StreamIdentityTarget::new(beta.clone(), Lifecycle::Active)
        .with_applications(true)
        .with_application_roles(vec!["admin".to_owned(), "inspector".to_owned()]);
    let idp_creates_before_beta = server.metrics().idp_creates;
    let missing_parent_err = reconciler.reconcile_stream(&beta_target).await.unwrap_err();
    assert!(
        matches!(
            missing_parent_err,
            IdentityError::AdminApiFailed {
                operation: "lookup_stream_realm_group",
                status_code: Some(404),
                retryable: true,
            }
        ),
        "missing Stream parent must be retryable 404, got: {missing_parent_err:?}"
    );
    assert_eq!(
        server.metrics().idp_creates,
        idp_creates_before_beta + 1,
        "missing parent group MUST NOT block Stream IdP JWKS registration"
    );
    // Rotate beta's keys while parent is STILL missing -> IdP JWKS rotation MUST STILL land!
    let key_b2 = TestRsaKeypair::from_prime_offsets("grp-beta-k2", KEY_PAIR_STREAM_A_V2);
    fetcher.set_keys("beta", &[&key_b2]);
    let idp_updates_before_rot = server.metrics().idp_updates;
    let _ = reconciler.reconcile_stream(&beta_target).await.unwrap_err();
    assert_eq!(
        server.metrics().idp_updates,
        idp_updates_before_rot + 1,
        "group lookup failure MUST NEVER stall vCluster JWKS key rotation"
    );
    // Once installation base creates `/werkhof/beta`, retry succeeds and creates `/werkhof/beta/inspector`.
    server.seed_stream_realm_group_parent("werkhof", "beta");
    assert_eq!(
        reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert!(
        server
            .get_child_group_names("werkhof", "beta")
            .contains("inspector")
    );

    // 4b. Malformed or mismatched `group-by-path` response (`path`, `name`, or missing `parentId`)
    //     fails closed with `identity-forbidden-realm-group` and ZERO `POST /children` writes (P2-3),
    //     while `403`/`500` on `POST /children` return exact retryable classification!
    let creates_before_mismatch = server.metrics().group_creates;
    for (desc, bad_payload) in [
        (
            "wrong-path",
            json!({"id": "g-bad-1", "name": "alpha", "path": "/forgejo", "parentId": "root-1"}),
        ),
        (
            "wrong-name",
            json!({"id": "g-bad-2", "name": "other", "path": "/werkhof/alpha", "parentId": "root-1"}),
        ),
        (
            "missing-parent-id",
            json!({"id": "g-bad-3", "name": "alpha", "path": "/werkhof/alpha"}),
        ),
    ] {
        server.state.lock().unwrap().override_group_by_path = Some(bad_payload);
        let err = reconciler
            .reconcile_stream(&web_only_target)
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            "identity-forbidden-realm-group",
            "group-by-path `{desc}` must fail closed"
        );
    }
    server.state.lock().unwrap().override_group_by_path = None;
    assert_eq!(server.metrics().group_creates, creates_before_mismatch);

    let new_role_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_applications(true)
        .with_application_roles(vec!["admin".to_owned(), "auditor".to_owned()]);
    for (forced_status, expected_code, expected_retryable) in [
        ("403 Forbidden", 403u16, false),
        ("500 Internal Server Error", 500u16, true),
    ] {
        server.state.lock().unwrap().force_group_create_status = Some(forced_status);
        let err = reconciler
            .reconcile_stream(&new_role_target)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                IdentityError::AdminApiFailed {
                    operation: "create_stream_realm_group",
                    status_code: Some(code),
                    retryable,
                } if code == expected_code && retryable == expected_retryable
            ),
            "POST /children {forced_status} expected ({expected_code}, retryable={expected_retryable}), got {err:?}"
        );
    }
    server.state.lock().unwrap().force_group_create_status = None;

    // 5. Non-canonical `groupScheme` treats Realm Group reconciliation as not applicable (`Ok`,
    //    ZERO `/groups` calls, never stalls JWKS, P1-1), and `reconcile_realm_groups = false`
    //    skips group calls cleanly.
    let lookups_before_scheme = server.metrics().group_lookups;
    let mut non_canon_cfg = cfg.clone();
    non_canon_cfg.group_scheme = "{factory}-{stream}-{role}".to_owned();
    let non_canon_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(non_canon_cfg).unwrap(),
    );
    assert_eq!(
        non_canon_reconciler
            .reconcile_stream(&web_only_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    assert_eq!(server.metrics().group_lookups, lookups_before_scheme);

    let mut disabled_cfg = cfg;
    disabled_cfg.reconcile_realm_groups = false;
    let disabled_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(disabled_cfg).unwrap(),
    );
    let extra_role_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_applications(true)
        .with_application_roles(vec!["admin".to_owned(), "not-reconciled".to_owned()]);
    assert_eq!(
        disabled_reconciler
            .reconcile_stream(&extra_role_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    assert_eq!(server.metrics().group_lookups, lookups_before_scheme);
    assert!(
        !server
            .get_child_group_names("werkhof", "alpha")
            .contains("not-reconciled")
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn canonical_realm_groups_zero_lockout_pre_209_upgrade_migration() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-mig-209", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("mig-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.werkhof.example.org";
    let app_domain = "apps.werkhof.example.org";
    let kernel_audience = "werkhof-kernel-api";

    let server = MockKeycloakServer::start(
        "werkhof-mig209",
        "workspace-controller-mig209",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    server.seed_stream_realm_group_parent("werkhof", "alpha");

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "mig-001");
    let sa_path = write_temp_sa_token("ws-mig209-mock", &ctrl_jwt);
    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.app_domain = Some(app_domain.to_owned());
    cfg.kernel_audience = Some(kernel_audience.to_owned());
    cfg.factory_name = Some("werkhof".to_owned());
    cfg.lowest_data_class = DEFAULT_LOWEST_DATA_CLASS.to_owned();
    cfg.hosted_model_clearance = DEFAULT_HOSTED_MODEL_CLEARANCE.to_owned();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(cfg).unwrap(),
    );

    let alpha = StreamName::parse("alpha").unwrap();
    let mcp_reg = StreamMcpRegistration {
        application_roles: vec!["admin".to_owned(), "sachbearbeiter".to_owned()],
        data_class: "normal".to_owned(),
        allowed_scopes: vec![MCP_SCOPE_READ.to_owned()],
        managed_client: None,
        cloud_connectors: Vec::new(),
    };
    let target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_isolated_confirmation_origin(true)
        .with_application_roles(vec!["admin".to_owned(), "sachbearbeiter".to_owned()])
        .with_mcp(Some(mcp_reg));

    // Seed initial state, then mutate mock Keycloak back into the exact pre-#209 state:
    // - legacy client roles on `stream-alpha`
    // - legacy `oidc-usermodel-client-role-mapper` on `stream-alpha-mcp` & `stream-alpha-mcp-kernel`
    // - legacy `scope-mappings` on `stream-alpha-mcp` & `stream-alpha-mcp-kernel`
    // - remove `/werkhof/alpha/sachbearbeiter` so upgrade must recreate it first.
    reconciler.reconcile_stream(&target).await.unwrap();
    server
        .state
        .lock()
        .unwrap()
        .groups
        .remove("/werkhof/alpha/sachbearbeiter");

    let legacy_admin = server.insert_legacy_client_role("stream-alpha", "admin");
    let legacy_sb = server.insert_legacy_client_role("stream-alpha", "sachbearbeiter");
    for mcp_cid in ["stream-alpha-mcp", "stream-alpha-mcp-kernel"] {
        server.insert_legacy_scope_mapping(mcp_cid, "stream-alpha", legacy_admin.clone());
        server.insert_legacy_scope_mapping(mcp_cid, "stream-alpha", legacy_sb.clone());
    }
    server.mutate_client_by_client_id("stream-alpha-mcp", |c| {
        let mappers = c["protocolMappers"].as_array_mut().unwrap();
        mappers.retain(|m| m["name"] != MAPPER_MCP_APPLICATION_ROLES);
        mappers.push(json!({
            "id": "legacy-mcp-app-roles",
            "name": MAPPER_MCP_APPLICATION_ROLES,
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "consentRequired": false,
            "config": {
                "usermodel.clientRoleMapping.clientId": "stream-alpha",
                "claim.name": "applicationRoles",
                "jsonType.label": "String",
                "multivalued": "true",
                "access.token.claim": "true",
            }
        }));
    });
    server.mutate_client_by_client_id("stream-alpha-mcp-kernel", |c| {
        let mappers = c["protocolMappers"].as_array_mut().unwrap();
        mappers.retain(|m| m["name"] != MAPPER_MCP_KERNEL_ROLES);
        mappers.push(json!({
            "id": "legacy-mcp-ke-app-roles",
            "name": "mcp-kernel-application-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "consentRequired": false,
            "config": {
                "usermodel.clientRoleMapping.clientId": "stream-alpha",
                "claim.name": "applicationRoles",
                "jsonType.label": "String",
                "multivalued": "true",
                "access.token.claim": "true",
            }
        }));
        mappers.push(json!({
            "id": "legacy-mcp-ke-scoped-roles",
            "name": "mcp-kernel-scoped-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "consentRequired": false,
            "config": {
                "usermodel.clientRoleMapping.clientId": "stream-alpha",
                "usermodel.clientRoleMapping.rolePrefix": "/werkhof/alpha/",
                "claim.name": "roles",
                "jsonType.label": "String",
                "multivalued": "true",
                "access.token.claim": "true",
            }
        }));
    });

    // Run rolling-upgrade reconciliation pass.
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Updated
    );
    // 1. Canonical Realm Group created.
    assert!(
        server
            .get_child_group_names("werkhof", "alpha")
            .contains("sachbearbeiter")
    );
    // 2. Both MCP clients switched to `oidc-group-membership-mapper` (`full.path: "true"`),
    //    legacy client-role mappers removed.
    let migrated_mcp = server.get_client_by_client_id("stream-alpha-mcp").unwrap();
    let app_roles_m = migrated_mcp["protocolMappers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == MAPPER_MCP_APPLICATION_ROLES)
        .unwrap();
    assert_eq!(
        app_roles_m["protocolMapper"],
        "oidc-group-membership-mapper"
    );
    assert_eq!(app_roles_m["config"]["full.path"], "true");

    let migrated_ke = server
        .get_client_by_client_id("stream-alpha-mcp-kernel")
        .unwrap();
    let ke_mappers = migrated_ke["protocolMappers"].as_array().unwrap();
    assert!(
        !ke_mappers
            .iter()
            .any(|m| m["protocolMapper"] == "oidc-usermodel-client-role-mapper"),
        "all legacy client-role mappers must be retired on stream-alpha-mcp-kernel"
    );
    let ke_roles_m = ke_mappers
        .iter()
        .find(|m| m["name"] == MAPPER_MCP_KERNEL_ROLES)
        .unwrap();
    assert_eq!(ke_roles_m["protocolMapper"], "oidc-group-membership-mapper");
    assert_eq!(ke_roles_m["config"]["claim.name"], "roles");
    assert_eq!(ke_roles_m["config"]["full.path"], "true");

    // 3. Pre-existing legacy `stream-alpha` client roles and `scope-mappings` are left inert
    //    (NOT destructively deleted) so binary rollback stays 100% lossless (P1-2).
    assert_eq!(
        server.get_client_role_names("stream-alpha"),
        BTreeSet::from(["admin".to_owned(), "sachbearbeiter".to_owned()])
    );
    assert_eq!(
        server.get_scope_mapping_role_names("stream-alpha-mcp", "stream-alpha"),
        BTreeSet::from(["admin".to_owned(), "sachbearbeiter".to_owned()])
    );
    assert_eq!(
        server.get_scope_mapping_role_names("stream-alpha-mcp-kernel", "stream-alpha"),
        BTreeSet::from(["admin".to_owned(), "sachbearbeiter".to_owned()])
    );

    // 4. Subsequent pass is strictly idempotent (`Unchanged`).
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
#[ignore = "requires the Keycloak container started by `make verify-identity-live`"]
async fn keycloak_live_ux1a_mcp_oauth_trust_tiers_scopes_roles_and_channel_isolation() {
    let env = |key: &str| std::env::var(key).unwrap_or_else(|_| panic!("{key} must be set"));
    let base_url = env("WS_IDENTITY_KEYCLOAK_URL");
    let realm = "werkhof-ux1a-live";
    let kc = LiveKeycloak::new(&base_url, realm);
    let realm_issuer = format!("{base_url}/realms/{realm}");
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let ctrl_client_id = "workspace-controller";
    let ctrl_sub = CONTROLLER_SA_SUBJECT;
    let entry_domain = "streams.werkhof.example.org";
    let app_domain = "apps.werkhof.example.org";
    let kernel_audience = "werkhof-kernel-api";
    let ctrl_key = TestRsaKeypair::from_prime_offsets("host-ctrl-ux1a", KEY_PAIR_CONTROLLER);
    let key_a1 = TestRsaKeypair::from_prime_offsets("ux1a-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let key_b1 = TestRsaKeypair::from_prime_offsets("ux1a-beta-k1", KEY_PAIR_STREAM_B_V1);

    // 1. Bootstrap realm with FGAP v2 (`adminPermissionsEnabled: true`) and
    //    `allowedProtocolMapperTypesForClientAdministrators` (ZERO `oidc-usermodel-client-role-mapper`,
    //    ZERO `manage-realm` / `manage-users` granted to controller, #209).
    let admin = kc.master_token().await;
    let post = http::Method::POST;
    let (status, body) = kc
        .send(
            post.clone(),
            "/admin/realms",
            Some(&admin),
            "application/json",
            serde_json::to_vec(&json!({
                "realm": realm,
                "enabled": true,
                "adminPermissionsEnabled": true,
                "sslRequired": "none",
                "attributes": {
                    "allowedProtocolMapperTypesForClientAdministrators": "oidc-audience-mapper,oidc-group-membership-mapper,oidc-hardcoded-claim-mapper,oidc-usermodel-property-mapper",
                },
            }))
            .unwrap(),
        )
        .await;
    assert_eq!(status, 201, "create UX-1a live realm failed: {body}");

    // Host IdP + least-privilege controller client (`manage-clients`, `manage-identity-providers`,
    // `query-groups` ONLY — zero `manage-groups`, zero `manage-users`, zero `manage-realm`).
    let ctrl_jwks = json!({ "keys": [ctrl_key.public_jwk_value()] }).to_string();
    let (status, body) = kc
        .admin(
            post.clone(),
            "/identity-provider/instances",
            &admin,
            Some(json!({
                "alias": "host-cluster", "providerId": "oidc", "enabled": true, "hideOnLogin": true,
                "config": {
                    "issuer": host_issuer, "useJwksUrl": "false", "validateSignature": "true",
                    "publicKeySignatureVerifier": ctrl_jwks, "supportsClientAssertions": "true",
                    "supportsClientAssertionReuse": "true", "fedClientAssertionMaxExp": "3600",
                },
            })),
        )
        .await;
    assert_eq!(status, 201, "create host IdP: {body}");

    let (status, body) = kc
        .admin(
            post.clone(),
            "/clients",
            &admin,
            Some(json!({
                "clientId": ctrl_client_id, "enabled": true, "publicClient": false,
                "serviceAccountsEnabled": true, "standardFlowEnabled": false,
                "directAccessGrantsEnabled": false, "fullScopeAllowed": false,
                "clientAuthenticatorType": "federated-jwt",
                "attributes": {"jwt.credential.issuer": "host-cluster", "jwt.credential.sub": ctrl_sub},
            })),
        )
        .await;
    assert_eq!(status, 201, "create controller client: {body}");

    let ctrl_uuid = kc.client_uuid(&admin, ctrl_client_id).await;
    let rm_uuid = kc.client_uuid(&admin, "realm-management").await;
    let mut ctrl_roles = Vec::new();
    for role in [
        "manage-clients",
        "manage-identity-providers",
        "query-groups",
    ] {
        let path = format!("/clients/{rm_uuid}/roles/{role}");
        ctrl_roles.push(kc.admin(http::Method::GET, &path, &admin, None).await.1);
    }
    let (_, sa_user) = kc
        .admin(
            http::Method::GET,
            &format!("/clients/{ctrl_uuid}/service-account-user"),
            &admin,
            None,
        )
        .await;
    let sa_user_id = sa_user["id"].as_str().unwrap().to_owned();
    let (status, _) = kc
        .admin(
            post.clone(),
            &format!("/users/{sa_user_id}/role-mappings/clients/{rm_uuid}"),
            &admin,
            Some(Value::Array(ctrl_roles.clone())),
        )
        .await;
    assert_eq!(status, 204);
    let (_, scopes) = kc
        .admin(http::Method::GET, "/client-scopes", &admin, None)
        .await;
    let admin_scope_id = scopes
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == ADMIN_API_SCOPE)
        .and_then(|s| s["id"].as_str())
        .unwrap()
        .to_owned();
    let (status, _) = kc
        .admin(
            post.clone(),
            &format!("/client-scopes/{admin_scope_id}/scope-mappings/clients/{rm_uuid}"),
            &admin,
            Some(Value::Array(ctrl_roles)),
        )
        .await;
    assert_eq!(status, 204);
    let (status, _) = kc
        .admin(
            http::Method::PUT,
            &format!("/clients/{ctrl_uuid}/optional-client-scopes/{admin_scope_id}"),
            &admin,
            None,
        )
        .await;
    assert_eq!(status, 204);

    // 1b. Bootstrap OpenTofu-owned Realm Groups (`/forgejo`, `/werkhof`, `/werkhof/alpha/{admin,gitops,lead}`,
    //     `/werkhof/beta/{admin,gitops,lead}`) — deliberately omitting enterprise roles `mitarbeit`
    //     and `beta-only` so `workspace-controller` must create them under Keycloak 26.8.2 FGAP v2!
    for top_name in ["forgejo", "werkhof"] {
        let (st, b) = kc
            .admin(
                post.clone(),
                "/groups",
                &admin,
                Some(json!({"name": top_name})),
            )
            .await;
        assert_eq!(st, 201, "create top group /{top_name}: {b}");
    }
    let (_, root_groups) = kc.admin(http::Method::GET, "/groups", &admin, None).await;
    let forgejo_gid = root_groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "forgejo")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let root_gid = root_groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "werkhof")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, alpha_g) = kc
        .admin(
            post.clone(),
            &format!("/groups/{root_gid}/children"),
            &admin,
            Some(json!({"name": "alpha"})),
        )
        .await;
    assert_eq!(st, 201, "create /werkhof/alpha: {alpha_g}");
    let alpha_gid = alpha_g["id"].as_str().unwrap().to_owned();
    let mut alpha_admin_gid = String::new();
    for platform_role in ["admin", "gitops", "lead"] {
        let (st, g) = kc
            .admin(
                post.clone(),
                &format!("/groups/{alpha_gid}/children"),
                &admin,
                Some(json!({"name": platform_role})),
            )
            .await;
        assert_eq!(st, 201, "create /werkhof/alpha/{platform_role}: {g}");
        if platform_role == "admin" {
            alpha_admin_gid = g["id"].as_str().unwrap().to_owned();
        }
    }
    let (st, beta_g) = kc
        .admin(
            post.clone(),
            &format!("/groups/{root_gid}/children"),
            &admin,
            Some(json!({"name": "beta"})),
        )
        .await;
    assert_eq!(st, 201, "create /werkhof/beta: {beta_g}");
    let beta_gid = beta_g["id"].as_str().unwrap().to_owned();
    let mut beta_admin_gid = String::new();
    for platform_role in ["admin", "gitops", "lead"] {
        let (st, g) = kc
            .admin(
                post.clone(),
                &format!("/groups/{beta_gid}/children"),
                &admin,
                Some(json!({"name": platform_role})),
            )
            .await;
        assert_eq!(st, 201, "create /werkhof/beta/{platform_role}: {g}");
        if platform_role == "admin" {
            beta_admin_gid = g["id"].as_str().unwrap().to_owned();
        }
    }

    // 1c. Wire Keycloak 26.8.2 FGAP v2 least-privilege permissions on `admin-permissions`:
    //     - `view` on `/werkhof` (`ebene1`)
    //     - `view` + `manage` strictly on `/werkhof/alpha` and `/werkhof/beta` (`ebene2`)
    //     - ZERO permissions on `/forgejo`, platform `blatt` groups (`admin`/`gitops`/`lead`),
    //       `manage-members`/`view-members`, or `users`.
    let ap_uuid = kc.client_uuid(&admin, "admin-permissions").await;
    let (_, ap_scopes) = kc
        .admin(
            http::Method::GET,
            &format!("/clients/{ap_uuid}/authz/resource-server/scope"),
            &admin,
            None,
        )
        .await;
    let ap_scope_id = |name: &str| -> String {
        ap_scopes
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("missing admin-permissions scope {name}: {ap_scopes}"))["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let view_scope_id = ap_scope_id("view");
    let manage_scope_id = ap_scope_id("manage");
    let (st, ctrl_pol) = kc
        .admin(
            post.clone(),
            &format!("/clients/{ap_uuid}/authz/resource-server/policy/user"),
            &admin,
            Some(json!({
                "name": "workspace-controller-sa",
                "type": "user",
                "logic": "POSITIVE",
                "users": [sa_user_id],
            })),
        )
        .await;
    assert_eq!(
        st, 201,
        "create FGAP v2 controller SA user policy: {ctrl_pol}"
    );
    let ctrl_pol_id = ctrl_pol["id"].as_str().unwrap().to_owned();
    let (st, perm_ebene1) = kc
        .admin(
            post.clone(),
            &format!("/clients/{ap_uuid}/authz/resource-server/permission/scope"),
            &admin,
            Some(json!({
                "name": "ctrl-view-werkhof",
                "type": "scope",
                "logic": "POSITIVE",
                "decisionStrategy": "UNANIMOUS",
                "resourceType": "Groups",
                "resources": [root_gid],
                "scopes": [view_scope_id],
                "policies": [ctrl_pol_id],
            })),
        )
        .await;
    assert_eq!(
        st, 201,
        "create FGAP v2 ebene1 view permission: {perm_ebene1}"
    );
    let (st, perm_ebene2) = kc
        .admin(
            post.clone(),
            &format!("/clients/{ap_uuid}/authz/resource-server/permission/scope"),
            &admin,
            Some(json!({
                "name": "ctrl-manage-streams",
                "type": "scope",
                "logic": "POSITIVE",
                "decisionStrategy": "UNANIMOUS",
                "resourceType": "Groups",
                "resources": [alpha_gid, beta_gid],
                "scopes": [view_scope_id, manage_scope_id],
                "policies": [ctrl_pol_id],
            })),
        )
        .await;
    assert_eq!(
        st, 201,
        "create FGAP v2 ebene2 view+manage permission: {perm_ebene2}"
    );

    // Kernel audience target client (`werkhof-kernel-api`), Stream-scoped host-service audience
    // client (`mod-catalog-api`, scoped strictly to Stream `alpha`), and an undeclared target
    // client (`undeclared-target-api`) for live D19 single-audience & refusal proofs.
    let module_audience = "mod-catalog-api";
    let undeclared_audience = "undeclared-target-api";
    for target_cid in [kernel_audience, module_audience, undeclared_audience] {
        let (status, body) = kc
            .admin(
                post.clone(),
                "/clients",
                &admin,
                Some(json!({
                    "clientId": target_cid,
                    "enabled": true,
                    "publicClient": false,
                    "bearerOnly": true,
                })),
            )
            .await;
        assert_eq!(
            status, 201,
            "create bearerOnly audience client {target_cid}: {body}"
        );
    }

    // 2. Reconcile Streams `alpha` (full UX-1a MCP + apps + usesKernel) and `beta` (for cross-Stream role isolation).
    let ctrl_jwt = make_controller_sa_jwt(&ctrl_key, host_issuer, &realm_issuer, "ux1a-live-1");
    let sa_path = write_temp_sa_token("ux1a-kc-live", &ctrl_jwt);
    let mut cfg = KeycloakAdapterConfig::new(
        format!("{base_url}/admin/realms/{realm}"),
        format!("{realm_issuer}/protocol/openid-connect/token"),
        ctrl_client_id,
    )
    .allow_loopback_http_for_tests();
    cfg.sa_token_path = sa_path.clone();
    cfg.app_domain = Some(app_domain.to_owned());
    cfg.kernel_audience = Some(kernel_audience.to_owned());
    cfg.host_service_audiences = vec![HostServiceAudienceRule {
        alias: "catalog-api".to_owned(),
        audience: module_audience.to_owned(),
        streams: Some(vec!["alpha".to_owned()]),
        workload_namespace: Some("apps".to_owned()),
    }];
    cfg.factory_name = Some("werkhof".to_owned());
    cfg.lowest_data_class = DEFAULT_LOWEST_DATA_CLASS.to_owned();
    cfg.hosted_model_clearance = DEFAULT_HOSTED_MODEL_CLEARANCE.to_owned();

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a1]);
    fetcher.set_keys("beta", &[&key_b1]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(cfg).unwrap(),
    );

    let alpha = StreamName::parse("alpha").unwrap();
    let beta = StreamName::parse("beta").unwrap();
    let alpha_issuer = StreamSaIssuer::for_stream(&alpha, entry_domain).unwrap();
    let beta_issuer = StreamSaIssuer::for_stream(&beta, entry_domain).unwrap();

    let alpha_mcp = StreamMcpRegistration {
        application_roles: vec!["admin".to_owned(), "mitarbeit".to_owned()],
        data_class: "vertraulich".to_owned(),
        allowed_scopes: vec![
            MCP_SCOPE_READ.to_owned(),
            MCP_SCOPE_DRAFT.to_owned(),
            MCP_SCOPE_UPLOAD.to_owned(),
        ],
        managed_client: Some(McpManagedClientSpec {
            enabled: true,
            subject_dn: "CN=managed-desktop.werkhof.example.org".to_owned(),
            redirect_uris: vec![MCP_LOOPBACK_REDIRECT_URI.to_owned()],
        }),
        cloud_connectors: vec![McpCloudConnectorSpec {
            vendor: "partner".to_owned(),
            redirect_uris: vec!["https://partner.example.org/oauth/cb".to_owned()],
        }],
    };
    let alpha_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_isolated_confirmation_origin(true)
        .with_application_roles(vec!["admin".to_owned(), "mitarbeit".to_owned()])
        .with_mcp(Some(alpha_mcp));
    let beta_mcp = StreamMcpRegistration {
        application_roles: vec!["admin".to_owned(), "beta-only".to_owned()],
        data_class: "normal".to_owned(),
        allowed_scopes: vec![MCP_SCOPE_READ.to_owned()],
        managed_client: None,
        cloud_connectors: Vec::new(),
    };
    // `beta` intentionally has `isolated_confirmation_origin == false` so we prove live on
    // Keycloak 26.8.2 that unisolated Streams omit `nexus_channel` on `-apps` and `-kernel`.
    let beta_target = StreamIdentityTarget::new(beta.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_application_roles(vec!["admin".to_owned(), "beta-only".to_owned()])
        .with_mcp(Some(beta_mcp));

    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    // Strict idempotency against live Keycloak 26.8.2 representation INCLUDING FGAP v2
    // `409 Conflict` child-group handling on BOTH Streams!
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );

    // 2a. Live proof of #209:
    //     - controller created `/werkhof/alpha/mitarbeit` and `/werkhof/beta/beta-only` under FGAP v2
    //     - ZERO legacy client roles on `stream-alpha` and `stream-beta`
    //     - controller's own RFC 7523 admin token receives `403 Forbidden` on `/forgejo`,
    //       top-level `POST /groups`, deleting platform `admin`, reading `/members`, and `/users`!
    let admin = kc.master_token().await;
    let (st, alpha_mitarbeit_g) = kc
        .admin(
            http::Method::GET,
            "/group-by-path/werkhof/alpha/mitarbeit",
            &admin,
            None,
        )
        .await;
    assert_eq!(
        st, 200,
        "controller must have created /werkhof/alpha/mitarbeit under FGAP v2: {alpha_mitarbeit_g}"
    );
    let alpha_mitarbeit_gid = alpha_mitarbeit_g["id"].as_str().unwrap().to_owned();
    let (st, beta_only_g) = kc
        .admin(
            http::Method::GET,
            "/group-by-path/werkhof/beta/beta-only",
            &admin,
            None,
        )
        .await;
    assert_eq!(
        st, 200,
        "controller must have created /werkhof/beta/beta-only under FGAP v2: {beta_only_g}"
    );
    let beta_only_gid = beta_only_g["id"].as_str().unwrap().to_owned();

    for wl_cid in ["stream-alpha", "stream-beta"] {
        let wl_uuid = kc.client_uuid(&admin, wl_cid).await;
        let (st, wl_roles) = kc
            .admin(
                http::Method::GET,
                &format!("/clients/{wl_uuid}/roles"),
                &admin,
                None,
            )
            .await;
        assert_eq!(st, 200);
        assert!(
            wl_roles.as_array().unwrap().is_empty(),
            "live {wl_cid} must have ZERO legacy client roles (#209): {wl_roles}"
        );
    }

    let ctrl_neg_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &realm_issuer, "ux1a-fgap-neg-1");
    let (st, ctrl_tok_val) = kc
        .token(
            realm,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", ctrl_client_id),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &ctrl_neg_jwt),
                ("scope", ADMIN_API_SCOPE),
            ],
        )
        .await;
    assert_eq!(
        st, 200,
        "controller RFC 7523 admin token failed: {ctrl_tok_val}"
    );
    let ctrl_bearer = ctrl_tok_val["access_token"].as_str().unwrap().to_owned();
    // Keycloak 26.8.2 FGAP v2 hides unpermitted paths on `group-by-path` (403/404, zero existence leak),
    // and enforces strict HTTP 403 Forbidden on every direct group/child/member/user operation.
    let (forgejo_path_st, forgejo_path_body) = kc
        .admin(
            http::Method::GET,
            "/group-by-path/forgejo",
            &ctrl_bearer,
            None,
        )
        .await;
    assert!(
        matches!(forgejo_path_st, 403 | 404),
        "FGAP v2 must hide or deny /group-by-path/forgejo, got {forgejo_path_st}: {forgejo_path_body}"
    );
    for (method, path, payload, desc) in [
        (
            http::Method::GET,
            format!("/groups/{forgejo_gid}"),
            None,
            "read /forgejo by id",
        ),
        (
            http::Method::POST,
            format!("/groups/{forgejo_gid}/children"),
            Some(json!({"name": "rogue-child"})),
            "create child under /forgejo",
        ),
        (
            http::Method::DELETE,
            format!("/groups/{forgejo_gid}"),
            None,
            "delete /forgejo",
        ),
        (
            http::Method::POST,
            "/groups".to_owned(),
            Some(json!({"name": "rogue-root"})),
            "create top-level group",
        ),
        (
            http::Method::DELETE,
            format!("/groups/{alpha_admin_gid}"),
            None,
            "delete platform /werkhof/alpha/admin",
        ),
        (
            http::Method::GET,
            format!("/groups/{alpha_gid}/members"),
            None,
            "read /werkhof/alpha members",
        ),
        (
            http::Method::GET,
            "/users".to_owned(),
            None,
            "list realm users",
        ),
    ] {
        let (neg_st, neg_body) = kc.admin(method, &path, &ctrl_bearer, payload).await;
        assert_eq!(
            neg_st, 403,
            "FGAP v2 least privilege must deny controller `{desc}` with 403, got {neg_st}: {neg_body}"
        );
    }

    // 2b. Live Keycloak 26.8.2 verification of canonical `baseUrl` on `stream-<name>-apps`
    //     (creation, non-browser emptiness, and drift repair when cleared or tampered).
    let admin = kc.master_token().await;
    let (_, alpha_apps_list) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-apps",
            &admin,
            None,
        )
        .await;
    let alpha_apps_obj = alpha_apps_list
        .as_array()
        .and_then(|arr| arr.first())
        .expect("live stream-alpha-apps must exist")
        .clone();
    assert_eq!(
        alpha_apps_obj["baseUrl"], "https://alpha.apps.werkhof.example.org/",
        "live Keycloak stream-alpha-apps must set canonical baseUrl"
    );
    assert_eq!(
        alpha_apps_obj
            .get("rootUrl")
            .and_then(Value::as_str)
            .unwrap_or(""),
        ""
    );
    assert_eq!(
        alpha_apps_obj
            .get("adminUrl")
            .and_then(Value::as_str)
            .unwrap_or(""),
        ""
    );
    assert_eq!(
        alpha_apps_obj["redirectUris"],
        json!(["https://alpha.apps.werkhof.example.org/oauth2/callback"])
    );
    for non_browser in [
        "stream-alpha",
        "stream-alpha-login",
        "stream-alpha-kernel",
        "stream-alpha-mcp",
    ] {
        let (_, list) = kc
            .admin(
                http::Method::GET,
                &format!("/clients?clientId={non_browser}"),
                &admin,
                None,
            )
            .await;
        let obj = list.as_array().and_then(|a| a.first()).unwrap();
        assert_eq!(
            obj.get("baseUrl").and_then(Value::as_str).unwrap_or(""),
            "",
            "live non-browser client {non_browser} must keep baseUrl empty"
        );
    }
    let alpha_apps_uuid = alpha_apps_obj["id"].as_str().unwrap().to_owned();
    for tampered_base in ["", "https://evil.example.invalid/"] {
        let mut mutated = alpha_apps_obj.clone();
        mutated
            .as_object_mut()
            .unwrap()
            .insert("baseUrl".to_owned(), json!(tampered_base));
        let (st, put_body) = kc
            .admin(
                http::Method::PUT,
                &format!("/clients/{alpha_apps_uuid}"),
                &admin,
                Some(mutated),
            )
            .await;
        assert_eq!(st, 204, "tampering live baseUrl failed: {put_body}");
        assert_eq!(
            reconciler
                .reconcile_stream(&alpha_target)
                .await
                .unwrap()
                .action,
            ReconcileAction::Updated,
            "live reconcile must repair tampered baseUrl={tampered_base:?}"
        );
        let (_, repaired_list) = kc
            .admin(
                http::Method::GET,
                "/clients?clientId=stream-alpha-apps",
                &admin,
                None,
            )
            .await;
        assert_eq!(
            repaired_list[0]["baseUrl"],
            "https://alpha.apps.werkhof.example.org/"
        );
    }
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );

    // 2c. Live Keycloak 26.8.2 verification of `app-preferred-username` mapper + drift repair
    //     under least-privilege `manage-clients` (zero `manage-realm`).
    let (_, alpha_apps_mappers) = kc
        .admin(
            http::Method::GET,
            &format!("/clients/{alpha_apps_uuid}/protocol-mappers/models"),
            &admin,
            None,
        )
        .await;
    let pu_mapper = alpha_apps_mappers
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == MAPPER_APP_PREFERRED_USERNAME)
        .expect("live stream-alpha-apps must carry app-preferred-username mapper");
    assert_eq!(pu_mapper["protocol"], "openid-connect");
    assert_eq!(
        pu_mapper["protocolMapper"],
        "oidc-usermodel-property-mapper"
    );
    assert_eq!(pu_mapper["config"]["user.attribute"], "username");
    assert_eq!(pu_mapper["config"]["claim.name"], "preferred_username");
    assert_eq!(pu_mapper["config"]["jsonType.label"], "String");
    assert_eq!(pu_mapper["config"]["id.token.claim"], "true");
    assert_eq!(pu_mapper["config"]["access.token.claim"], "true");
    assert_eq!(pu_mapper["config"]["userinfo.token.claim"], "true");
    let pu_mapper_id = pu_mapper["id"].as_str().unwrap().to_owned();
    let (st_del, del_body) = kc
        .admin(
            http::Method::DELETE,
            &format!("/clients/{alpha_apps_uuid}/protocol-mappers/models/{pu_mapper_id}"),
            &admin,
            None,
        )
        .await;
    assert_eq!(
        st_del, 204,
        "deleting live app-preferred-username failed: {del_body}"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated,
        "live reconcile must repair dropped app-preferred-username"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged,
        "live reconcile after app-preferred-username repair must be idempotent"
    );

    // 3. Assign users purely to canonical Realm Groups (ZERO client-role mappings, #209!):
    //    - `alice`: `/werkhof/alpha/admin`, `/werkhof/alpha/mitarbeit` (controller-created!),
    //      `/werkhof/beta/admin`, and `/werkhof/beta/beta-only` (controller-created!)
    //    - `bob`: ONLY `/werkhof/beta/admin` and `/werkhof/beta/beta-only`
    for (uname, pass, group_ids) in [
        (
            "alice-ux1a",
            "alice-pass-ux1a",
            vec![
                alpha_admin_gid.as_str(),
                alpha_mitarbeit_gid.as_str(),
                beta_admin_gid.as_str(),
                beta_only_gid.as_str(),
            ],
        ),
        (
            "bob-ux1a",
            "bob-pass-ux1a",
            vec![beta_admin_gid.as_str(), beta_only_gid.as_str()],
        ),
    ] {
        let (status, body) = kc
            .admin(
                post.clone(),
                "/users",
                &admin,
                Some(json!({
                    "username": uname,
                    "firstName": "Test",
                    "lastName": "User",
                    "email": format!("{uname}@werkhof.example.invalid"),
                    "enabled": true,
                    "emailVerified": true,
                    "credentials": [{"type": "password", "value": pass, "temporary": false}],
                })),
            )
            .await;
        assert_eq!(status, 201, "create user {uname}: {body}");
        let (_, users) = kc
            .admin(
                http::Method::GET,
                &format!("/users?username={uname}"),
                &admin,
                None,
            )
            .await;
        let uid = users[0]["id"].as_str().unwrap();
        for gid in group_ids {
            let (status, _) = kc
                .admin(
                    http::Method::PUT,
                    &format!("/users/{uid}/groups/{gid}"),
                    &admin,
                    None,
                )
                .await;
            assert_eq!(status, 204);
        }
    }

    // 4. Live RFC 8252 ephemeral loopback PKCE on `stream-alpha-mcp` (exact registered
    //    `http://127.0.0.1/callback` with zero `*`):
    //    - Two distinct ephemeral ports (`41234`, `52345`) SUCCEED.
    //    - Wrong path (`/wrong`) and wrong host (`http://localhost:41234/callback`) FAIL with 400!
    let verifier_1 = "ux1a-live-pkce-verifier-alpha-port-41234-00000000001";
    let verifier_2 = "ux1a-live-pkce-verifier-alpha-port-52345-00000000002";
    let (bad_path_status, _, _) = kc
        .pkce_auth_start(
            "stream-alpha-mcp",
            "http://127.0.0.1:41234/wrong",
            "openid nexus:mcp:read",
            verifier_1,
        )
        .await;
    assert_eq!(
        bad_path_status, 400,
        "wrong loopback path must fail with 400"
    );
    let (bad_host_status, _, _) = kc
        .pkce_auth_start(
            "stream-alpha-mcp",
            "http://localhost:41234/callback",
            "openid nexus:mcp:read",
            verifier_1,
        )
        .await;
    assert_eq!(
        bad_host_status, 400,
        "non-127.0.0.1 host must fail with 400"
    );

    // 4a. `alice` with bare `scope="openid"` receives ZERO `nexus:mcp:*` scopes!
    let (status, bare_tok) = kc
        .pkce_login_token(
            "stream-alpha-mcp",
            "http://127.0.0.1:41234/callback",
            "openid",
            "alice-ux1a",
            "alice-pass-ux1a",
            verifier_1,
        )
        .await;
    assert_eq!(
        status, 200,
        "PKCE port 41234 bare openid failed: {bare_tok}"
    );
    let bare_claims = DecodedJwtClaims::from_json_value(
        &decode_jwt_part(bare_tok["access_token"].as_str().unwrap(), 1).unwrap(),
    )
    .unwrap();
    assert!(!bare_claims.scope.contains(MCP_SCOPE_READ));
    assert!(!bare_claims.scope.contains(MCP_SCOPE_DRAFT));
    assert!(!bare_claims.scope.contains(MCP_SCOPE_UPLOAD));

    // 4b. `alice` on a SECOND ephemeral port (`52345`) with `scope="openid nexus:mcp:read"`:
    //     - `applicationRoles` carries canonical `/{factory}/{stream}/{role}` Realm Groups
    //       (including controller-created `/werkhof/alpha/mitarbeit`!)
    //     - `groups` / `roles` absent on MCP frontend access tokens
    //     - `nexus_channel: "mcp-public"`, `client_trust_tier: "public-loopback"`, `destination_clearance: "normal"`
    //     - `check_mcp_admission` PASSES strictly against `/werkhof/alpha/`
    //     - `check_mcp_operation_scope(Read)` PASSES; `Draft` and `Upload` return 403 `insufficient_scope`!
    let (status, alice_mcp_tok) = kc
        .pkce_login_token(
            "stream-alpha-mcp",
            "http://127.0.0.1:52345/callback",
            "openid nexus:mcp:read",
            "alice-ux1a",
            "alice-pass-ux1a",
            verifier_2,
        )
        .await;
    assert_eq!(
        status, 200,
        "PKCE port 52345 read scope failed: {alice_mcp_tok}"
    );
    let alice_mcp_raw = alice_mcp_tok["access_token"].as_str().unwrap().to_owned();
    let alice_mcp_json = decode_jwt_part(&alice_mcp_raw, 1).unwrap();
    assert!(
        alice_mcp_json.get("groups").is_none() && alice_mcp_json.get("roles").is_none(),
        "public MCP token must keep groups/roles absent and map canonical Realm Groups into applicationRoles: {alice_mcp_json}"
    );
    let alice_mcp_claims = DecodedJwtClaims::from_json_value(&alice_mcp_json).unwrap();
    let alice_app_roles: BTreeSet<&str> = alice_mcp_claims
        .application_roles
        .iter()
        .map(String::as_str)
        .collect();
    assert!(
        alice_app_roles.contains("/werkhof/alpha/admin")
            && alice_app_roles.contains("/werkhof/alpha/mitarbeit"),
        "stream-alpha-mcp must carry canonical /werkhof/alpha/* Realm Groups (including controller-created mitarbeit): {alice_mcp_json}"
    );
    // Positive control on `stream-beta-mcp`: `alice` carries `/werkhof/beta/beta-only`
    // (created declaratively by `workspace-controller` under FGAP v2).
    let (status, alice_beta_mcp_tok) = kc
        .pkce_login_token(
            "stream-beta-mcp",
            "http://127.0.0.1:42348/callback",
            "openid nexus:mcp:read",
            "alice-ux1a",
            "alice-pass-ux1a",
            "ux1a-live-pkce-verifier-alice-beta-positive-00009",
        )
        .await;
    assert_eq!(
        status, 200,
        "PKCE alice on stream-beta-mcp failed: {alice_beta_mcp_tok}"
    );
    let alice_beta_claims = DecodedJwtClaims::from_json_value(
        &decode_jwt_part(alice_beta_mcp_tok["access_token"].as_str().unwrap(), 1).unwrap(),
    )
    .unwrap();
    let alice_beta_roles: BTreeSet<&str> = alice_beta_claims
        .application_roles
        .iter()
        .map(String::as_str)
        .collect();
    assert!(
        alice_beta_roles.contains("/werkhof/beta/admin")
            && alice_beta_roles.contains("/werkhof/beta/beta-only"),
        "positive control: alice must carry canonical /werkhof/beta/{{admin,beta-only}} on stream-beta-mcp"
    );
    assert_eq!(
        check_mcp_admission(
            &alice_beta_claims,
            "https://beta-mcp.apps.werkhof.example.org/mcp",
            "/werkhof/beta/",
            &["admin".to_owned(), "beta-only".to_owned()],
        ),
        Ok(())
    );
    assert_eq!(
        alice_mcp_claims.nexus_channel.as_deref(),
        Some(CHANNEL_MCP_PUBLIC)
    );
    assert_eq!(
        alice_mcp_claims.client_trust_tier.as_deref(),
        Some(TRUST_TIER_PUBLIC_LOOPBACK)
    );
    assert_eq!(
        alice_mcp_claims.destination_clearance.as_deref(),
        Some(DEFAULT_LOWEST_DATA_CLASS)
    );
    let alpha_roles = vec!["admin".to_owned(), "mitarbeit".to_owned()];
    assert_eq!(
        check_mcp_admission(
            &alice_mcp_claims,
            "https://alpha-mcp.apps.werkhof.example.org/mcp",
            "/werkhof/alpha/",
            &alpha_roles,
        ),
        Ok(())
    );
    assert_eq!(
        check_mcp_operation_scope(&alice_mcp_claims, McpOperation::Read),
        Ok(())
    );
    let draft_rej = check_mcp_operation_scope(&alice_mcp_claims, McpOperation::Draft).unwrap_err();
    assert_eq!(draft_rej.status, 403);
    assert_eq!(draft_rej.error, "insufficient_scope");
    assert_eq!(
        draft_rej.www_authenticate.as_deref(),
        Some("Bearer error=\"insufficient_scope\", scope=\"nexus:mcp:draft\"")
    );
    let upload_rej =
        check_mcp_operation_scope(&alice_mcp_claims, McpOperation::Upload).unwrap_err();
    assert_eq!(upload_rej.status, 403);
    assert_eq!(upload_rej.error, "insufficient_scope");
    assert_eq!(
        upload_rej.www_authenticate.as_deref(),
        Some("Bearer error=\"insufficient_scope\", scope=\"nexus:upload\"")
    );

    // 4c. `bob` (ONLY in `/werkhof/beta/*` groups) carries ZERO `/werkhof/alpha/*` groups ->
    //     `check_mcp_admission` strictly refuses foreign-Stream `/werkhof/beta/admin` with 403 `insufficient_role`!
    let verifier_bob = "ux1a-live-pkce-verifier-bob-beta-only-0000000000003";
    let (status, bob_mcp_tok) = kc
        .pkce_login_token(
            "stream-alpha-mcp",
            "http://127.0.0.1:41234/callback",
            "openid nexus:mcp:read",
            "bob-ux1a",
            "bob-pass-ux1a",
            verifier_bob,
        )
        .await;
    assert_eq!(status, 200, "PKCE bob login failed: {bob_mcp_tok}");
    let bob_claims = DecodedJwtClaims::from_json_value(
        &decode_jwt_part(bob_mcp_tok["access_token"].as_str().unwrap(), 1).unwrap(),
    )
    .unwrap();
    assert!(
        !bob_claims
            .application_roles
            .iter()
            .any(|g| g.starts_with("/werkhof/alpha/")),
        "bob must not hold any /werkhof/alpha/* group"
    );
    let bob_rej = check_mcp_admission(
        &bob_claims,
        "https://alpha-mcp.apps.werkhof.example.org/mcp",
        "/werkhof/alpha/",
        &alpha_roles,
    )
    .unwrap_err();
    assert_eq!(bob_rej.status, 403);
    assert_eq!(bob_rej.error, "insufficient_role");

    // 5. Live RFC 8693 channel separation on Keycloak 26.8.2:
    //    - Exchanging `alice`'s MCP token at `stream-alpha-kernel` returns 403!
    //    - Exchanging `alice`'s MCP token at `stream-alpha-mcp-kernel` returns 200 with
    //      `aud == kernel_audience`, `nexus_channel == "mcp"`, `human == true`, `applicationRoles == ["admin"]`,
    //      and ZERO realm `roles`/`groups` (no foreign-Stream `/werkhof/beta/admin` leak, MF-4)!
    //      `check_first_party_channel_write` rejects it on every first-party-only endpoint!
    //    - Exchanging `alice`'s First-Party `stream-alpha-apps` PKCE token (`isolatedConfirmationOrigin == true`)
    //      at `stream-alpha-kernel` returns 200 with `nexus_channel == "first-party"`
    //      -> `check_first_party_channel_write` PASSES!
    //    - Exchanging `alice`'s `stream-beta-apps` PKCE token (`isolatedConfirmationOrigin == false`)
    //      at `stream-beta-kernel` returns 200 WITHOUT `nexus_channel`
    //      -> `check_first_party_channel_write` REFUSES it (MF-3a live proof)!
    let is_first_party_endpoint = |method: &str, path: &str| {
        method == "POST"
            && matches!(
                path,
                "/v1/actions/confirm" | "/v1/holds/h1/answer" | "/v1/sessions/start"
            )
    };
    let now_ke = unix_now_secs();
    let fp_ke_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": STREAM_KERNEL_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-fp-ke-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let mcp_ke_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": STREAM_MCP_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-mcp-ke-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let beta_ke_assertion = key_b1.sign_rs256_jwt(&json!({
        "iss": beta_issuer.as_str(),
        "sub": STREAM_KERNEL_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-beta-ke-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));

    let (status, cross_chan_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_ke_assertion),
                ("subject_token", &alice_mcp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 403,
        "MCP token MUST NOT exchange at first-party stream-alpha-kernel: {cross_chan_refused}"
    );

    let (status, mcp_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-mcp-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &mcp_ke_assertion),
                ("subject_token", &alice_mcp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live MCP RFC 8693 exchange at stream-alpha-mcp-kernel failed: {mcp_exchanged}"
    );
    let mcp_ex_json = decode_jwt_part(mcp_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert!(
        mcp_ex_json.get("groups").is_none(),
        "stream-alpha-mcp-kernel must keep groups absent (maps canonical Realm Groups into roles): {mcp_ex_json}"
    );
    let mcp_ex_roles: BTreeSet<&str> = mcp_ex_json
        .get("roles")
        .and_then(Value::as_array)
        .expect("stream-alpha-mcp-kernel must emit canonical roles")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        mcp_ex_roles.contains("/werkhof/alpha/admin")
            && mcp_ex_roles.contains("/werkhof/alpha/mitarbeit"),
        "stream-alpha-mcp-kernel must carry canonical /werkhof/alpha/{{admin,mitarbeit}} roles matching stream-alpha-kernel: {mcp_ex_json}"
    );
    let mcp_ex_claims = DecodedJwtClaims::from_json_value(&mcp_ex_json).unwrap();
    assert!(mcp_ex_claims.aud.iter().any(|a| a == kernel_audience));
    assert_eq!(mcp_ex_claims.nexus_channel.as_deref(), Some(CHANNEL_MCP));
    assert_eq!(mcp_ex_claims.human, Some(true));
    assert!(
        mcp_ex_claims.application_roles.is_empty(),
        "stream-alpha-mcp-kernel mirrors stream-alpha-kernel (`roles` only, zero duplicate applicationRoles): {mcp_ex_json}"
    );
    for ep_path in [
        "/v1/actions/confirm",
        "/v1/holds/h1/answer",
        "/v1/sessions/start",
    ] {
        let rej = check_first_party_channel_write(
            &mcp_ex_claims,
            kernel_audience,
            "POST",
            ep_path,
            is_first_party_endpoint,
        )
        .unwrap_err();
        assert_eq!(
            rej.status, 403,
            "MCP-exchanged token must be refused on {ep_path}"
        );
        assert_eq!(rej.error, "first_party_channel_required");
    }

    // First-party PKCE login on isolated `stream-alpha-apps` -> exchanged at `stream-alpha-kernel`.
    let verifier_fp = "ux1a-live-pkce-verifier-alice-first-party-000000004";
    let (status, fp_tok) = kc
        .pkce_login_token(
            "stream-alpha-apps",
            "https://alpha.apps.werkhof.example.org/oauth2/callback",
            "openid",
            "alice-ux1a",
            "alice-pass-ux1a",
            verifier_fp,
        )
        .await;
    assert_eq!(status, 200, "PKCE stream-alpha-apps login failed: {fp_tok}");
    let fp_raw = fp_tok["access_token"].as_str().unwrap().to_owned();
    let fp_raw_json = decode_jwt_part(&fp_raw, 1).unwrap();
    let fp_id_json = decode_jwt_part(fp_tok["id_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(
        fp_raw_json
            .get("preferred_username")
            .and_then(Value::as_str),
        Some("alice-ux1a"),
        "live stream-alpha-apps access_token must carry preferred_username: {fp_raw_json}"
    );
    assert_eq!(
        fp_id_json.get("preferred_username").and_then(Value::as_str),
        Some("alice-ux1a"),
        "live stream-alpha-apps id_token must carry preferred_username: {fp_id_json}"
    );
    let bearer_fp = format!("Bearer {fp_raw}");
    let (ui_status, _, ui_body) = kc
        .send_raw(
            http::Method::GET,
            &format!("/realms/{realm}/protocol/openid-connect/userinfo"),
            &[("Authorization", bearer_fp.as_str())],
            Vec::new(),
        )
        .await;
    assert_eq!(ui_status, 200, "live userinfo failed: {ui_body}");
    let ui_json: Value = serde_json::from_str(&ui_body).unwrap();
    assert_eq!(
        ui_json.get("preferred_username").and_then(Value::as_str),
        Some("alice-ux1a"),
        "live stream-alpha-apps userinfo must carry preferred_username: {ui_json}"
    );
    let fp_raw_claims = DecodedJwtClaims::from_json_value(&fp_raw_json).unwrap();
    assert_eq!(
        fp_raw_claims.nexus_channel.as_deref(),
        Some(CHANNEL_FIRST_PARTY)
    );
    let (status, fp_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_ke_assertion),
                ("subject_token", &fp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live first-party RFC 8693 exchange at stream-alpha-kernel failed: {fp_exchanged}"
    );
    let fp_ex_json = decode_jwt_part(fp_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert!(
        fp_ex_json.get("preferred_username").is_none(),
        "exchanged kernel token must remain minimal without preferred_username: {fp_ex_json}"
    );
    // D19 live proof: requesting `audience=<kernelAudience>` on a Stream that ALSO declares
    // `hostServices[].audience` yields exact single audience `<kernelAudience>` with ZERO
    // `<moduleAudience>` leak!
    assert_eq!(
        fp_ex_json.get("aud"),
        Some(&Value::String(kernel_audience.to_owned())),
        "live stream-alpha-kernel exchange for kernelAudience must carry exact single aud (zero module leak): {fp_ex_json}"
    );
    assert_eq!(
        fp_ex_json.get("azp"),
        Some(&Value::String("stream-alpha-kernel".to_owned()))
    );
    assert_eq!(fp_ex_json.get("human"), Some(&Value::Bool(true)));
    assert!(
        fp_ex_json
            .get("roles")
            .and_then(Value::as_array)
            .is_some_and(|r| r.iter().any(|v| v == "/werkhof/alpha/admin")),
        "live stream-alpha-kernel kernel exchange must carry roles: {fp_ex_json}"
    );
    let fp_ex_claims = DecodedJwtClaims::from_json_value(&fp_ex_json).unwrap();
    assert_eq!(
        fp_ex_claims.nexus_channel.as_deref(),
        Some(CHANNEL_FIRST_PARTY)
    );
    for ep_path in [
        "/v1/actions/confirm",
        "/v1/holds/h1/answer",
        "/v1/sessions/start",
    ] {
        assert_eq!(
            check_first_party_channel_write(
                &fp_ex_claims,
                kernel_audience,
                "POST",
                ep_path,
                is_first_party_endpoint,
            ),
            Ok(()),
            "first-party exchanged token must be admitted on {ep_path}"
        );
    }

    // D19 live proof (omitted-audience regression guard): omitting `audience=` on `stream-alpha-kernel`
    // STILL yields exact single `aud == <kernelAudience>` (ZERO `<moduleAudience>` leak!), and
    // requesting `audience=<moduleAudience>` on `stream-alpha-kernel` is REFUSED fail-closed (400).
    let fp_no_aud_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": STREAM_KERNEL_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-fp-noaud-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, fp_no_aud_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_no_aud_assertion),
                ("subject_token", &fp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live omitted-audience exchange at stream-alpha-kernel failed: {fp_no_aud_exchanged}"
    );
    let fp_no_aud_json =
        decode_jwt_part(fp_no_aud_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(
        fp_no_aud_json.get("aud"),
        Some(&Value::String(kernel_audience.to_owned())),
        "omitting audience on stream-alpha-kernel must emit ONLY kernelAudience (D19): {fp_no_aud_json}"
    );
    let fp_ke_mod_refuse_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": STREAM_KERNEL_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-fp-kemod-refuse-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, ke_mod_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_ke_mod_refuse_assertion),
                ("subject_token", &fp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", module_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 400,
        "live stream-alpha-kernel must stay strictly kernel-only and refuse {module_audience}: {ke_mod_refused}"
    );

    // D19 live host-service single-audience exchange proof on dedicated client
    // `stream-alpha-host-catalog-api` (authenticated with its unique derived virtual SA subject
    // `system:serviceaccount:apps:host-exchange-catalog-api`):
    // 1. `audience=<moduleAudience>` -> 200, exact single `aud == <moduleAudience>` (ZERO `<kernelAudience>` leak!),
    //    `roles`, `human: true`, `azp: stream-alpha-host-catalog-api`, ZERO `nexus_channel`.
    let alpha_hs_sub = "system:serviceaccount:apps:host-exchange-catalog-api";
    let fp_mod_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": alpha_hs_sub,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-fp-mod-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, mod_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-host-catalog-api"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_mod_assertion),
                ("subject_token", &fp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", module_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live host-service RFC 8693 exchange (aud={module_audience}) at stream-alpha-host-catalog-api failed: {mod_exchanged}"
    );
    let mod_ex_json = decode_jwt_part(mod_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(
        mod_ex_json.get("aud"),
        Some(&Value::String(module_audience.to_owned())),
        "live stream-alpha-host-catalog-api exchange for moduleAudience must carry exact single aud (zero kernelAudience leak): {mod_ex_json}"
    );
    assert_eq!(
        mod_ex_json.get("azp"),
        Some(&Value::String("stream-alpha-host-catalog-api".to_owned()))
    );
    assert_eq!(mod_ex_json.get("human"), Some(&Value::Bool(true)));
    assert!(
        mod_ex_json.get("nexus_channel").is_none(),
        "host-service exchange token must never carry kernel nexus_channel: {mod_ex_json}"
    );
    assert!(
        mod_ex_json.get("preferred_username").is_none(),
        "host-service exchange token must remain minimal without preferred_username: {mod_ex_json}"
    );
    assert!(
        mod_ex_json
            .get("roles")
            .and_then(Value::as_array)
            .is_some_and(|r| r.iter().any(|v| v == "/werkhof/alpha/admin")),
        "live stream-alpha-host-catalog-api exchange must carry roles: {mod_ex_json}"
    );

    // 2. Omitting `audience=` on `stream-alpha-host-catalog-api` ALSO yields exact single
    //    `aud == <moduleAudience>` (zero `<kernelAudience>`, zero `nexus_channel`, D19).
    let fp_mod_noaud_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": alpha_hs_sub,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-fp-mod-noaud-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, mod_noaud_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-host-catalog-api"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_mod_noaud_assertion),
                ("subject_token", &fp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live omitted-audience exchange at stream-alpha-host-catalog-api failed: {mod_noaud_exchanged}"
    );
    let mod_noaud_json =
        decode_jwt_part(mod_noaud_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(
        mod_noaud_json.get("aud"),
        Some(&Value::String(module_audience.to_owned())),
        "omitting audience on stream-alpha-host-catalog-api must emit ONLY moduleAudience: {mod_noaud_json}"
    );
    assert!(mod_noaud_json.get("nexus_channel").is_none());
    assert!(
        mod_noaud_json.get("preferred_username").is_none(),
        "omitted-audience host-service exchange token must remain minimal without preferred_username: {mod_noaud_json}"
    );

    // 3. Requesting `kernelAudience` OR an undeclared enabled realm client (`undeclared-target-api`)
    //    at `stream-alpha-host-catalog-api` is REFUSED fail-closed (400)!
    for (tag, bad_aud) in [("kern", kernel_audience), ("undec", undeclared_audience)] {
        let hs_bad_assertion = key_a1.sign_rs256_jwt(&json!({
            "iss": alpha_issuer.as_str(),
            "sub": alpha_hs_sub,
            "aud": realm_issuer,
            "jti": format!("ux1a-live-hs-bad-{tag}-{now_ke}"),
            "iat": now_ke,
            "nbf": now_ke,
            "exp": now_ke + 600,
        }));
        let (status, bad_refused) = kc
            .token(
                realm,
                &[
                    ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                    ("client_id", "stream-alpha-host-catalog-api"),
                    ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                    ("client_assertion", &hs_bad_assertion),
                    ("subject_token", &fp_raw),
                    ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                    ("audience", bad_aud),
                ],
            )
            .await;
        assert_eq!(
            status, 400,
            "live stream-alpha-host-catalog-api MUST refuse audience {bad_aud}: {bad_refused}"
        );
    }

    // 4. Presenting an MCP subject token at `stream-alpha-host-catalog-api` is REFUSED (403)!
    let hs_mcp_sub_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": alpha_hs_sub,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-hs-mcp-sub-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, hs_mcp_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-host-catalog-api"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &hs_mcp_sub_assertion),
                ("subject_token", &alice_mcp_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", module_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 403,
        "MCP subject token MUST NOT exchange at first-party stream-alpha-host-catalog-api: {hs_mcp_refused}"
    );

    // Unisolated Stream `beta` (`isolatedConfirmationOrigin == false`): neither `stream-beta-apps`
    // nor `stream-beta-kernel` stamps `nexus_channel`, so first-party-only writes are refused!
    let verifier_beta_apps = "ux1a-live-pkce-verifier-alice-beta-unisolated-00005";
    let (status, beta_apps_tok) = kc
        .pkce_login_token(
            "stream-beta-apps",
            "https://beta.apps.werkhof.example.org/oauth2/callback",
            "openid",
            "alice-ux1a",
            "alice-pass-ux1a",
            verifier_beta_apps,
        )
        .await;
    assert_eq!(
        status, 200,
        "PKCE stream-beta-apps login failed: {beta_apps_tok}"
    );
    let beta_apps_raw = beta_apps_tok["access_token"].as_str().unwrap().to_owned();
    let beta_apps_json = decode_jwt_part(&beta_apps_raw, 1).unwrap();
    let beta_apps_id_json =
        decode_jwt_part(beta_apps_tok["id_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(
        beta_apps_json
            .get("preferred_username")
            .and_then(Value::as_str),
        Some("alice-ux1a"),
        "unisolated stream-beta-apps access_token must carry preferred_username: {beta_apps_json}"
    );
    assert_eq!(
        beta_apps_id_json
            .get("preferred_username")
            .and_then(Value::as_str),
        Some("alice-ux1a"),
        "unisolated stream-beta-apps id_token must carry preferred_username: {beta_apps_id_json}"
    );
    assert!(
        beta_apps_json.get("nexus_channel").is_none(),
        "unisolated stream-beta-apps must omit nexus_channel: {beta_apps_json}"
    );
    let (status, beta_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-beta-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &beta_ke_assertion),
                ("subject_token", &beta_apps_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live unisolated RFC 8693 exchange at stream-beta-kernel failed: {beta_exchanged}"
    );
    let beta_ex_json =
        decode_jwt_part(beta_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert_eq!(
        beta_ex_json.get("aud"),
        Some(&Value::String(kernel_audience.to_owned()))
    );
    assert!(
        beta_ex_json.get("nexus_channel").is_none(),
        "unisolated stream-beta-kernel must omit nexus_channel: {beta_ex_json}"
    );
    assert!(
        beta_ex_json.get("preferred_username").is_none(),
        "unisolated stream-beta-kernel must remain minimal without preferred_username: {beta_ex_json}"
    );
    // Stream `beta` is NOT in `host_service_audiences[0].streams` (`["alpha"]`), so requesting
    // `audience=<moduleAudience>` from `stream-beta-kernel` is REFUSED fail-closed (400)!
    let beta_mod_assertion = key_b1.sign_rs256_jwt(&json!({
        "iss": beta_issuer.as_str(),
        "sub": STREAM_KERNEL_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-beta-mod-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, beta_mod_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-beta-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &beta_mod_assertion),
                ("subject_token", &beta_apps_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", module_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 400,
        "live stream-beta-kernel MUST refuse alpha-only host-service audience {module_audience}: {beta_mod_refused}"
    );
    // Stream `beta` ALSO has no `stream-beta-host-catalog-api` client; presenting a `host-exchange-catalog-api`
    // assertion from `beta`'s issuer fails closed (401)!
    let beta_hs_forged = key_b1.sign_rs256_jwt(&json!({
        "iss": beta_issuer.as_str(),
        "sub": "system:serviceaccount:apps:host-exchange-catalog-api",
        "aud": realm_issuer,
        "jti": format!("ux1a-live-beta-hs-forged-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, beta_hs_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-beta-host-catalog-api"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &beta_hs_forged),
                ("subject_token", &beta_apps_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", module_audience),
            ],
        )
        .await;
    assert!(
        status == 400 || status == 401,
        "non-matching Stream beta must have no stream-beta-host-catalog-api client: {status} {beta_hs_refused}"
    );
    let beta_ex_claims = DecodedJwtClaims::from_json_value(&beta_ex_json).unwrap();
    assert_eq!(
        check_first_party_channel_write(
            &beta_ex_claims,
            kernel_audience,
            "POST",
            "/v1/actions/confirm",
            is_first_party_endpoint,
        )
        .unwrap_err()
        .error,
        "first_party_channel_required"
    );

    // 6. Live `client-x509` exact-DN + non-regex negative control + RFC 8693 exchange proof on
    //    `stream-alpha-mcp-managed`, plus cloud connector & realm scope verification.
    let admin = kc.master_token().await;
    let (_, managed_list) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-mcp-managed",
            &admin,
            None,
        )
        .await;
    let live_managed = &managed_list[0];
    assert_eq!(live_managed["clientAuthenticatorType"], CLIENT_AUTH_X509);
    assert_eq!(
        live_managed["attributes"][ATTR_TLS_CLIENT_CERT_BOUND_ACCESS_TOKENS],
        "false"
    );
    assert_eq!(
        live_managed["attributes"][ATTR_X509_SUBJECTDN],
        "CN=managed-desktop.werkhof.example.org"
    );
    assert_eq!(live_managed["attributes"][ATTR_X509_ALLOW_REGEX], "false");

    let exact_cert_b64 = b64_std_encode(&build_self_signed_x509_der(
        &key_a1,
        "managed-desktop.werkhof.example.org",
    ));
    // `.` replaced with `X`: would match if `x509.allow.regex.pattern.comparison` were `"true"`.
    let regex_bait_cert_b64 = b64_std_encode(&build_self_signed_x509_der(
        &key_a1,
        "managed-desktopXwerkhof.example.org",
    ));

    // 6a. Missing X.509 client certificate -> 401!
    let (status, no_cert_body) = kc
        .pkce_login_token_with_headers(
            "stream-alpha-mcp-managed",
            "http://127.0.0.1:42345/callback",
            "openid nexus:mcp:read",
            "alice-ux1a",
            "alice-pass-ux1a",
            "ux1a-live-pkce-verifier-managed-nocert-0000000006",
            &[],
        )
        .await;
    assert_eq!(
        status, 401,
        "stream-alpha-mcp-managed must refuse missing X.509 cert: {no_cert_body}"
    );

    // 6b. Regex-bait Subject DN (`CN=managed-desktopXwerkhof.example.org`) -> 401!
    let (status, bait_cert_body) = kc
        .pkce_login_token_with_headers(
            "stream-alpha-mcp-managed",
            "http://127.0.0.1:42346/callback",
            "openid nexus:mcp:read",
            "alice-ux1a",
            "alice-pass-ux1a",
            "ux1a-live-pkce-verifier-managed-bait-00000000007",
            &[("x-ssl-client-cert", &regex_bait_cert_b64)],
        )
        .await;
    assert_eq!(
        status, 401,
        "stream-alpha-mcp-managed must refuse regex-bait Subject DN: {bait_cert_body}"
    );

    // 6c. Exact Subject DN (`CN=managed-desktop.werkhof.example.org`) -> 200 OK!
    let (status, managed_tok) = kc
        .pkce_login_token_with_headers(
            "stream-alpha-mcp-managed",
            "http://127.0.0.1:42347/callback",
            "openid nexus:mcp:read",
            "alice-ux1a",
            "alice-pass-ux1a",
            "ux1a-live-pkce-verifier-managed-exact-0000000008",
            &[("x-ssl-client-cert", &exact_cert_b64)],
        )
        .await;
    assert_eq!(
        status, 200,
        "stream-alpha-mcp-managed exact X.509 cert login failed: {managed_tok}"
    );
    let managed_raw = managed_tok["access_token"].as_str().unwrap().to_owned();
    let managed_json = decode_jwt_part(&managed_raw, 1).unwrap();
    assert!(
        managed_json.get("groups").is_none() && managed_json.get("roles").is_none(),
        "managed MCP token must never leak realm groups/roles: {managed_json}"
    );
    let managed_claims = DecodedJwtClaims::from_json_value(&managed_json).unwrap();
    assert_eq!(
        managed_claims.nexus_channel.as_deref(),
        Some(CHANNEL_MCP_MANAGED)
    );
    assert_eq!(
        managed_claims.client_trust_tier.as_deref(),
        Some(TRUST_TIER_MANAGED_MTLS)
    );
    assert_eq!(
        managed_claims.destination_clearance.as_deref(),
        Some("vertraulich")
    );
    assert!(
        managed_claims
            .application_roles
            .iter()
            .any(|r| r == "/werkhof/alpha/admin")
            && managed_claims
                .application_roles
                .iter()
                .any(|r| r == "/werkhof/alpha/mitarbeit"),
        "managed MCP token must carry canonical /werkhof/alpha/{{admin,mitarbeit}} Realm Groups: {managed_json}"
    );
    assert_eq!(
        check_mcp_admission(
            &managed_claims,
            "https://alpha-mcp.apps.werkhof.example.org/mcp",
            "/werkhof/alpha/",
            &alpha_roles,
        ),
        Ok(())
    );
    // Presenter-binding gate check: a managed-mTLS token without `cnf.x5t#S256` fails closed (401)
    // whenever the mTLS presenter-binding helper is enforced.
    let cnf_rej =
        check_managed_presenter_binding(&managed_claims, Some("thumbprint-1")).unwrap_err();
    assert_eq!(cnf_rej.status, 401);
    assert_eq!(cnf_rej.error, "invalid_token");

    // 6d. Live RFC 8693 exchange of the `stream-alpha-mcp-managed` access token succeeds at
    //     `stream-alpha-mcp-kernel` (200, `nexus_channel: "mcp"`, zero `roles`/`groups`) and
    //     is refused at first-party `stream-alpha-kernel` (403)!
    let (status, managed_exchanged) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-mcp-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &mcp_ke_assertion),
                ("subject_token", &managed_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 200,
        "live managed MCP RFC 8693 exchange at stream-alpha-mcp-kernel failed: {managed_exchanged}"
    );
    let managed_ex_json =
        decode_jwt_part(managed_exchanged["access_token"].as_str().unwrap(), 1).unwrap();
    assert!(
        managed_ex_json.get("groups").is_none(),
        "managed MCP kernel exchange must never leak realm groups: {managed_ex_json}"
    );
    let managed_ex_roles: BTreeSet<&str> = managed_ex_json
        .get("roles")
        .and_then(Value::as_array)
        .expect("managed MCP kernel exchange must emit canonical roles")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        managed_ex_roles.contains("/werkhof/alpha/admin")
            && managed_ex_roles.contains("/werkhof/alpha/mitarbeit"),
        "managed MCP kernel exchange must carry canonical /werkhof/alpha/{{admin,mitarbeit}} roles: {managed_ex_json}"
    );
    let managed_ex_claims = DecodedJwtClaims::from_json_value(&managed_ex_json).unwrap();
    assert!(managed_ex_claims.aud.iter().any(|a| a == kernel_audience));
    assert_eq!(
        managed_ex_claims.nexus_channel.as_deref(),
        Some(CHANNEL_MCP)
    );
    assert_eq!(managed_ex_claims.human, Some(true));
    assert!(managed_ex_claims.application_roles.is_empty());
    let (status, managed_cross_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &fp_ke_assertion),
                ("subject_token", &managed_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", kernel_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 403,
        "managed MCP token MUST NOT exchange at first-party stream-alpha-kernel: {managed_cross_refused}"
    );
    // MCP kernel exchange client (`stream-alpha-mcp-kernel`) stays kernel-only and MUST refuse
    // `hostServices[].audience` (`mod-catalog-api`) fail-closed (400).
    let mcp_mod_assertion = key_a1.sign_rs256_jwt(&json!({
        "iss": alpha_issuer.as_str(),
        "sub": STREAM_MCP_EXCHANGE_SUBJECT,
        "aud": realm_issuer,
        "jti": format!("ux1a-live-mcp-mod-1-{now_ke}"),
        "iat": now_ke,
        "nbf": now_ke,
        "exp": now_ke + 600,
    }));
    let (status, mcp_mod_refused) = kc
        .token(
            realm,
            &[
                ("grant_type", RFC8693_TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", "stream-alpha-mcp-kernel"),
                ("client_assertion_type", RFC7523_JWT_BEARER_ASSERTION_TYPE),
                ("client_assertion", &mcp_mod_assertion),
                ("subject_token", &managed_raw),
                ("subject_token_type", RFC8693_ACCESS_TOKEN_TYPE),
                ("audience", module_audience),
            ],
        )
        .await;
    assert_eq!(
        status, 400,
        "stream-alpha-mcp-kernel must stay kernel-only and refuse host-service audience {module_audience}: {mcp_mod_refused}"
    );

    // 6e. Live cloud connector + realm MCP scope attribute verification.
    let (_, cloud_list) = kc
        .admin(
            http::Method::GET,
            "/clients?clientId=stream-alpha-mcp-cloud-partner",
            &admin,
            None,
        )
        .await;
    let live_cloud = &cloud_list[0];
    assert_eq!(
        live_cloud["redirectUris"],
        json!(["https://partner.example.org/oauth/cb"])
    );
    let cloud_uuid = live_cloud["id"].as_str().unwrap();
    let (_, cloud_mappers) = kc
        .admin(
            http::Method::GET,
            &format!("/clients/{cloud_uuid}/protocol-mappers/models"),
            &admin,
            None,
        )
        .await;
    assert!(cloud_mappers.as_array().unwrap().iter().any(
        |m| m["name"] == MAPPER_MCP_CHANNEL && m["config"]["claim.value"] == CHANNEL_MCP_CLOUD
    ));
    assert!(
        cloud_mappers
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == MAPPER_MCP_DESTINATION_CLEARANCE
                && m["config"]["claim.value"] == DEFAULT_HOSTED_MODEL_CLEARANCE)
    );
    let (_, live_scopes) = kc
        .admin(http::Method::GET, "/client-scopes", &admin, None)
        .await;
    for scope_name in [MCP_SCOPE_READ, MCP_SCOPE_DRAFT, MCP_SCOPE_UPLOAD] {
        let sc = live_scopes
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == scope_name)
            .unwrap_or_else(|| panic!("missing live realm scope {scope_name}"));
        assert_eq!(sc["attributes"]["include.in.token.scope"], "true");
        assert_eq!(sc["attributes"]["display.on.consent.screen"], "false");
        let sc_id = sc["id"].as_str().unwrap();
        let (_, sc_mappers) = kc
            .admin(
                http::Method::GET,
                &format!("/client-scopes/{sc_id}/protocol-mappers/models"),
                &admin,
                None,
            )
            .await;
        assert!(
            sc_mappers.as_array().unwrap().is_empty(),
            "live realm scope {scope_name} must have zero protocol mappers: {sc_mappers}"
        );
    }

    // 7. Detach removes ALL MCP clients and `find_remaining_stream_registration` returns `Ok(None)`.
    assert_eq!(
        reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert_eq!(
        reconciler
            .adapter()
            .find_remaining_stream_registration(&alpha, &alpha_issuer)
            .await
            .unwrap(),
        None
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn kernel_exchange_host_service_audiences_scoping_drift_repair_and_refusal() {
    let entry_domain = "ws.kestrel.example.org";
    let kernel_audience = "kestrel-kernel-api";
    let scoped_audience = "mod-catalog-api";
    let shared_audience = "mod-shared-api";
    let undeclared_audience = "mod-undeclared-api";

    let ctrl_key = TestRsaKeypair::from_prime_offsets("hs-ctrl-1", KEY_PAIR_CONTROLLER);
    let key_alpha = TestRsaKeypair::from_prime_offsets("hs-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let key_beta = TestRsaKeypair::from_prime_offsets("hs-beta-k1", KEY_PAIR_STREAM_B_V1);

    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let server = MockKeycloakServer::start(
        "kestrel",
        "workspace-controller-kestrel",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    let ctrl_jwt = make_controller_sa_jwt(
        &ctrl_key,
        host_issuer,
        &server.realm_issuer(),
        "hs-ctrl-jti-1",
    );
    let sa_path = write_temp_sa_token("host-svc-aud-ctrl", &ctrl_jwt);

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_alpha]);
    fetcher.set_keys("beta", &[&key_beta]);

    let alpha = StreamName::parse("alpha").unwrap();
    let beta = StreamName::parse("beta").unwrap();
    let alpha_issuer = StreamSaIssuer::for_stream(&alpha, entry_domain).unwrap();
    let beta_issuer = StreamSaIssuer::for_stream(&beta, entry_domain).unwrap();

    // Register enabled bearerOnly target clients in mock Keycloak.
    for (uuid, cid) in [
        ("kc-target-kern", kernel_audience),
        ("kc-target-scoped", scoped_audience),
        ("kc-target-shared", shared_audience),
        ("kc-target-undec", undeclared_audience),
    ] {
        let mut obj = Map::new();
        obj.insert("id".to_owned(), Value::String(uuid.to_owned()));
        obj.insert("clientId".to_owned(), Value::String(cid.to_owned()));
        obj.insert("enabled".to_owned(), Value::Bool(true));
        obj.insert("publicClient".to_owned(), Value::Bool(false));
        obj.insert("bearerOnly".to_owned(), Value::Bool(true));
        server.insert_preexisting_client(uuid, obj);
    }

    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.kernel_audience = Some(kernel_audience.to_owned());
    cfg.app_domain = Some("apps.kestrel.example.org".to_owned());
    cfg.host_service_audiences = vec![
        HostServiceAudienceRule {
            alias: "catalog-api".to_owned(),
            audience: scoped_audience.to_owned(),
            streams: Some(vec!["alpha".to_owned()]),
            workload_namespace: Some("apps".to_owned()),
        },
        HostServiceAudienceRule {
            alias: "shared-api".to_owned(),
            audience: shared_audience.to_owned(),
            streams: None,
            workload_namespace: None,
        },
    ];
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(cfg.clone()).unwrap(),
    );

    let alpha_target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_isolated_confirmation_origin(true);
    let beta_target = StreamIdentityTarget::new(beta.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true);

    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Created
    );

    // Strict idempotency (zero writes on second pass).
    let m0 = server.metrics();
    assert_eq!(
        reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged
    );
    let m1 = server.metrics();
    assert_eq!(m1.admin_updates, m0.admin_updates);
    assert_eq!(m1.mapper_updates, m0.mapper_updates);

    // Verify Option A client isolation:
    // - `stream-alpha-kernel` & `stream-beta-kernel` stay 100% kernel-only (zero host-service mappers).
    // - `stream-alpha-host-catalog-api`, `stream-alpha-host-shared-api`, and `stream-beta-host-shared-api`
    //   exist with unique `host-exchange-<alias>` subjects and sole audience mappers (zero nexus_channel).
    // - `stream-beta-host-catalog-api` does NOT exist.
    // - `stream-alpha-apps` maps `aud` to `stream-alpha-kernel` + both alpha host-service clients;
    //   `stream-alpha-login` NEVER receives any host-service mapper.
    let alpha_ke = server
        .get_client_by_client_id("stream-alpha-kernel")
        .unwrap();
    let beta_ke = server
        .get_client_by_client_id("stream-beta-kernel")
        .unwrap();
    let alpha_hs_cat = server
        .get_client_by_client_id("stream-alpha-host-catalog-api")
        .unwrap();
    let alpha_hs_shared = server
        .get_client_by_client_id("stream-alpha-host-shared-api")
        .unwrap();
    let beta_hs_shared = server
        .get_client_by_client_id("stream-beta-host-shared-api")
        .unwrap();
    assert!(
        server
            .get_client_by_client_id("stream-beta-host-catalog-api")
            .is_none(),
        "beta must not receive alpha-scoped stream-beta-host-catalog-api client"
    );
    let alpha_apps = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    let beta_apps = server.get_client_by_client_id("stream-beta-apps").unwrap();
    let alpha_login = server
        .get_client_by_client_id("stream-alpha-login")
        .unwrap();

    assert_eq!(
        alpha_hs_cat["attributes"][ATTR_WORKSPACE_CLIENT_ROLE],
        CLIENT_ROLE_HOST_SERVICE_EXCHANGE
    );
    assert_eq!(
        alpha_hs_cat["attributes"]["jwt.credential.sub"],
        "system:serviceaccount:apps:host-exchange-catalog-api"
    );
    assert_eq!(
        alpha_hs_shared["attributes"]["jwt.credential.sub"],
        "system:serviceaccount:default:host-exchange-shared-api"
    );
    assert_eq!(
        beta_hs_shared["attributes"]["jwt.credential.sub"],
        "system:serviceaccount:default:host-exchange-shared-api"
    );

    let mapper_names = |client: &Map<String, Value>| -> Vec<String> {
        let mut names: Vec<String> = client["protocolMappers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        mapper_names(&alpha_ke),
        vec![
            MAPPER_KERNEL_AUDIENCE.to_owned(),
            MAPPER_KERNEL_CHANNEL.to_owned(),
            MAPPER_KERNEL_HUMAN.to_owned(),
            MAPPER_KERNEL_ROLES.to_owned(),
        ]
    );
    assert_eq!(
        mapper_names(&beta_ke),
        vec![
            MAPPER_KERNEL_AUDIENCE.to_owned(),
            MAPPER_KERNEL_HUMAN.to_owned(),
            MAPPER_KERNEL_ROLES.to_owned(),
        ]
    );
    for hs_client in [&alpha_hs_cat, &alpha_hs_shared, &beta_hs_shared] {
        assert_eq!(
            mapper_names(hs_client),
            vec![
                MAPPER_HOST_SERVICE_AUDIENCE.to_owned(),
                MAPPER_HOST_SERVICE_HUMAN.to_owned(),
                MAPPER_HOST_SERVICE_ROLES.to_owned(),
            ]
        );
    }
    assert_eq!(
        mapper_names(&alpha_apps),
        vec![
            MAPPER_APP_CHANNEL.to_owned(),
            MAPPER_APP_GROUPS.to_owned(),
            format!("{MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX}catalog-api"),
            format!("{MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX}shared-api"),
            MAPPER_APP_HUMAN.to_owned(),
            MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE.to_owned(),
            MAPPER_APP_PREFERRED_USERNAME.to_owned(),
        ]
    );
    assert_eq!(
        mapper_names(&beta_apps),
        vec![
            MAPPER_APP_GROUPS.to_owned(),
            format!("{MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX}shared-api"),
            MAPPER_APP_HUMAN.to_owned(),
            MAPPER_APP_KERNEL_EXCHANGE_AUDIENCE.to_owned(),
            MAPPER_APP_PREFERRED_USERNAME.to_owned(),
        ]
    );
    assert!(
        !mapper_names(&alpha_login)
            .iter()
            .any(|n| n.contains("host-service")),
        "stream-alpha-login must never receive host-service mappers"
    );

    // Exchange proofs (including omitted-`audience=` D19 proofs on BOTH `-kernel` and `-host-*`):
    let realm_issuer = server.realm_issuer();
    let sign_sa_jwt = |key: &TestRsaKeypair, issuer: &StreamSaIssuer, sub: &str, jti: &str| {
        let now = unix_now_secs();
        key.sign_rs256_jwt(&json!({
            "iss": issuer.as_str(),
            "sub": sub,
            "aud": realm_issuer,
            "jti": jti,
            "iat": now,
            "nbf": now,
            "exp": now + 600,
        }))
    };
    let alpha_sub_tok = server.mint_realm_human_token(
        "acct-human-001",
        "stream-alpha-apps",
        &[
            "stream-alpha-kernel",
            "stream-alpha-host-catalog-api",
            "stream-alpha-host-shared-api",
        ],
        &["/kestrel/alpha/admin"],
        600,
    );
    // 1. `stream-alpha-kernel`: both explicit `audience=<kernelAudience>` AND omitted `audience=`
    //    yield exact single `aud == <kernelAudience>` (zero module leak!); requesting `<scoped_audience>` -> 400.
    for (jti, req_aud) in [
        ("hs-alpha-ke-exp", Some(kernel_audience)),
        ("hs-alpha-ke-omitted", None),
    ] {
        let jwt = sign_sa_jwt(
            &key_alpha,
            &alpha_issuer,
            STREAM_KERNEL_EXCHANGE_SUBJECT,
            jti,
        );
        let (st, body) = server
            .present_token_exchange("stream-alpha-kernel", &jwt, &alpha_sub_tok, req_aud, None)
            .await;
        assert_eq!(st, 200, "kernel exchange ({jti}) failed: {body}");
        let parsed: Value = serde_json::from_str(&body).unwrap();
        let claims = server.verify_realm_token(parsed["access_token"].as_str().unwrap());
        assert_eq!(claims["aud"], Value::String(kernel_audience.to_owned()));
        assert_eq!(claims["azp"], "stream-alpha-kernel");
        assert_eq!(claims["human"], Value::Bool(true));
        assert_eq!(claims["nexus_channel"], CHANNEL_FIRST_PARTY);
    }
    let ke_mod_jwt = sign_sa_jwt(
        &key_alpha,
        &alpha_issuer,
        STREAM_KERNEL_EXCHANGE_SUBJECT,
        "hs-alpha-ke-refuse-mod",
    );
    let (st_ke_mod, _) = server
        .present_token_exchange(
            "stream-alpha-kernel",
            &ke_mod_jwt,
            &alpha_sub_tok,
            Some(scoped_audience),
            None,
        )
        .await;
    assert_eq!(
        st_ke_mod, 400,
        "stream-alpha-kernel must refuse host-service audience"
    );

    // 2. `stream-alpha-host-catalog-api`: both explicit `audience=<scoped_audience>` AND omitted
    //    `audience=` yield exact single `aud == <scoped_audience>`, ZERO `nexus_channel`, `human: true`, `roles`.
    let alpha_cat_sub = "system:serviceaccount:apps:host-exchange-catalog-api";
    for (jti, req_aud) in [
        ("hs-alpha-cat-exp", Some(scoped_audience)),
        ("hs-alpha-cat-omitted", None),
    ] {
        let jwt = sign_sa_jwt(&key_alpha, &alpha_issuer, alpha_cat_sub, jti);
        let (st, body) = server
            .present_token_exchange(
                "stream-alpha-host-catalog-api",
                &jwt,
                &alpha_sub_tok,
                req_aud,
                None,
            )
            .await;
        assert_eq!(st, 200, "host-service exchange ({jti}) failed: {body}");
        let parsed: Value = serde_json::from_str(&body).unwrap();
        let claims = server.verify_realm_token(parsed["access_token"].as_str().unwrap());
        assert_eq!(claims["aud"], Value::String(scoped_audience.to_owned()));
        assert_eq!(claims["azp"], "stream-alpha-host-catalog-api");
        assert_eq!(claims["human"], Value::Bool(true));
        assert_eq!(claims["roles"], json!(["/kestrel/alpha/admin"]));
        assert!(claims.get("nexus_channel").is_none());
    }
    for (jti, bad_aud) in [
        ("hs-alpha-cat-kern", kernel_audience),
        ("hs-alpha-cat-shared", shared_audience),
        ("hs-alpha-cat-undec", undeclared_audience),
    ] {
        let jwt = sign_sa_jwt(&key_alpha, &alpha_issuer, alpha_cat_sub, jti);
        let (st, _) = server
            .present_token_exchange(
                "stream-alpha-host-catalog-api",
                &jwt,
                &alpha_sub_tok,
                Some(bad_aud),
                None,
            )
            .await;
        assert_eq!(
            st, 400,
            "stream-alpha-host-catalog-api must refuse foreign audience {bad_aud}"
        );
    }

    // 3. Cross-Stream scoping proof: `stream-beta-host-shared-api` exchanges for `shared_audience`
    //    and refuses `scoped_audience`.
    let beta_sub_tok = server.mint_realm_human_token(
        "acct-human-002",
        "stream-beta-apps",
        &["stream-beta-kernel", "stream-beta-host-shared-api"],
        &["/kestrel/beta/admin"],
        600,
    );
    let beta_shared_sub = "system:serviceaccount:default:host-exchange-shared-api";
    let beta_shared_jwt = sign_sa_jwt(&key_beta, &beta_issuer, beta_shared_sub, "hs-beta-shared-1");
    let (st_beta_shared, body_beta_shared) = server
        .present_token_exchange(
            "stream-beta-host-shared-api",
            &beta_shared_jwt,
            &beta_sub_tok,
            Some(shared_audience),
            None,
        )
        .await;
    assert_eq!(
        st_beta_shared, 200,
        "beta shared audience failed: {body_beta_shared}"
    );
    let beta_claims = server.verify_realm_token(
        serde_json::from_str::<Value>(&body_beta_shared).unwrap()["access_token"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(
        beta_claims["aud"],
        Value::String(shared_audience.to_owned())
    );
    assert!(beta_claims.get("nexus_channel").is_none());

    let beta_scoped_jwt = sign_sa_jwt(&key_beta, &beta_issuer, beta_shared_sub, "hs-beta-scoped-1");
    let (st_beta_scoped, _) = server
        .present_token_exchange(
            "stream-beta-host-shared-api",
            &beta_scoped_jwt,
            &beta_sub_tok,
            Some(scoped_audience),
            None,
        )
        .await;
    assert_eq!(
        st_beta_scoped, 400,
        "stream-beta-host-shared-api must refuse alpha-only host-service audience"
    );

    // 4. Removal & Detach proof: dropping `catalog-api` from config deletes
    //    `stream-alpha-host-catalog-api` AND removes its mapper from `stream-alpha-apps`,
    //    and detaching `alpha` removes all remaining `-host-*` clients cleanly.
    let mut reduced_cfg = cfg.clone();
    reduced_cfg.host_service_audiences = vec![HostServiceAudienceRule {
        alias: "shared-api".to_owned(),
        audience: shared_audience.to_owned(),
        streams: None,
        workload_namespace: None,
    }];
    let reduced_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(reduced_cfg).unwrap(),
    );
    assert_eq!(
        reduced_reconciler
            .reconcile_stream(&alpha_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Updated
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-host-catalog-api")
            .is_none(),
        "removed host service client must be deleted on reconcile"
    );
    assert!(
        server
            .get_client_by_client_id("stream-alpha-host-shared-api")
            .is_some()
    );
    let alpha_apps_after = server.get_client_by_client_id("stream-alpha-apps").unwrap();
    assert!(
        !mapper_names(&alpha_apps_after).contains(&format!(
            "{MAPPER_APP_HOST_SERVICE_EXCHANGE_AUDIENCE_PREFIX}catalog-api"
        )),
        "removed host service exchange audience mapper must be pruned from stream-alpha-apps"
    );
    assert_eq!(
        reduced_reconciler
            .reconcile_stream(&StreamIdentityTarget::new(
                alpha.clone(),
                Lifecycle::Detached
            ))
            .await
            .unwrap()
            .action,
        ReconcileAction::Deleted
    );
    assert_eq!(
        reduced_reconciler
            .adapter()
            .find_remaining_stream_registration(&alpha, &alpha_issuer)
            .await
            .unwrap(),
        None
    );

    // Unmanaged client outside the reserved alias namespace (`stream-beta-host-gateway`, where
    // `gateway` is forbidden as a host-service alias) is ignored cleanly, whereas an unmanaged
    // client inside the reserved alias namespace (`stream-beta-host-portal`) fails closed.
    let mut non_alias_client = Map::new();
    non_alias_client.insert(
        "id".to_owned(),
        Value::String("manual-non-alias-host-uuid".to_owned()),
    );
    non_alias_client.insert(
        "clientId".to_owned(),
        Value::String("stream-beta-host-gateway".to_owned()),
    );
    non_alias_client.insert("publicClient".to_owned(), Value::Bool(true));
    server.insert_preexisting_client("manual-non-alias-host-uuid", non_alias_client);
    assert_eq!(
        reduced_reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap()
            .action,
        ReconcileAction::Unchanged,
        "unmanaged client outside reserved host-service alias namespace must not disrupt reconcile"
    );
    let mut reserved_alias_client = Map::new();
    reserved_alias_client.insert(
        "id".to_owned(),
        Value::String("manual-reserved-host-uuid".to_owned()),
    );
    reserved_alias_client.insert(
        "clientId".to_owned(),
        Value::String("stream-beta-host-portal".to_owned()),
    );
    reserved_alias_client.insert("publicClient".to_owned(), Value::Bool(true));
    server.insert_preexisting_client("manual-reserved-host-uuid", reserved_alias_client);
    assert_eq!(
        reduced_reconciler
            .reconcile_stream(&beta_target)
            .await
            .unwrap_err()
            .code(),
        "identity-ownership-conflict",
        "unmanaged client inside reserved stream-<name>-host-<alias> namespace must fail closed"
    );

    // Env-var parsing + fail-closed validation via `IdentityRuntimeConfig::from_controller_config_and_env`.
    let base_ctrl = ControllerConfig {
        namespace: DnsLabel::parse("ws-ctrl", "namespace").unwrap(),
        lease_name: DnsLabel::parse("ws-lease", "leaseName").unwrap(),
        holder_identity: "hs-test-replica".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 1,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint: None,
        otel_service_name: "hs-test".to_owned(),
        otel_headers: Redacted::new(Vec::new()),
        installation_name: Some(DnsLabel::parse("kestrel-eu", "installationName").unwrap()),
        webhook_hmac_secret: None,
    };
    let base_env = |extra: &[(&'static str, &'static str)]| {
        let mut map = BTreeMap::from([
            (
                "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL",
                "https://id.kestrel.example.org/admin/realms/kestrel",
            ),
            (
                "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
                "https://id.kestrel.example.org/realms/kestrel",
            ),
            (
                "WORKSPACE_CONTROLLER_LABEL_PREFIX",
                "ws.kestrel.example.org",
            ),
            (
                "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
                "ws.kestrel.example.org",
            ),
            (
                "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
                "workspace-controller",
            ),
            ("WORKSPACE_CONTROLLER_KERNEL_AUDIENCE", "kestrel-kernel-api"),
            (
                "WORKSPACE_CONTROLLER_APP_DOMAIN",
                "apps.kestrel.example.org",
            ),
        ]);
        for (k, v) in extra {
            map.insert(*k, *v);
        }
        move |k: &str| map.get(k).map(|v| (*v).to_owned())
    };
    let ok_rt = IdentityRuntimeConfig::from_controller_config_and_env(
        &base_ctrl,
        base_env(&[(
            "WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON",
            r#"[{"alias":"catalog-api","audience":"mod-catalog-api","streams":["alpha"],"workloadNamespace":"apps"}]"#,
        )]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(ok_rt.keycloak().host_service_audiences.len(), 1);
    assert_eq!(
        ok_rt.keycloak().host_service_audiences[0].alias,
        "catalog-api"
    );
    assert_eq!(
        ok_rt.keycloak().host_service_audiences[0]
            .workload_namespace
            .as_deref(),
        Some("apps")
    );

    for bad_json in [
        "not-json",
        r#"[{"alias":"kernel","audience":"mod-a"}]"#,
        r#"[{"alias":"catalog-api","audience":"stream-alpha"}]"#,
        r#"[{"alias":"catalog-api","audience":"forgejo"}]"#,
        r#"[{"alias":"catalog-api","audience":"realm-management"}]"#,
        r#"[{"alias":"catalog-api","audience":"account"}]"#,
        r#"[{"alias":"catalog-api","audience":"kestrel-kernel-api"}]"#,
        r#"[{"alias":"catalog-api","audience":"workspace-controller"}]"#,
        r#"[{"alias":"catalog-api","audience":"https://alpha-mcp.apps.kestrel.example.org/mcp"}]"#,
        r#"[{"alias":"catalog-api","audience":"https://ledger-mcp.apps.kestrel.example.org/mcp"}]"#,
        r#"[{"alias":"catalog-api","audience":"mod-a","workloadNamespace":"kube-system"}]"#,
        r#"[{"alias":"catalog-api","audience":"mod-a","streams":[]}]"#,
        r#"[{"alias":"a","audience":"dup"},{"alias":"b","audience":"dup"}]"#,
    ] {
        assert!(
            IdentityRuntimeConfig::from_controller_config_and_env(
                &base_ctrl,
                base_env(&[("WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON", bad_json)]),
            )
            .is_err(),
            "expected fail-closed config rejection for {bad_json}"
        );
    }

    // Custom `clientIdTemplate` with 60 stripped chars still succeeds when `hostServices` is
    // empty (preserving the 62-char pre-host-services budget), and fails closed once a
    // host-service alias pushes `<template>-host-<alias>` over 128 chars for a 35-char Stream.
    const LONG_TPL: &str = "pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp{stream}";
    assert_eq!(LONG_TPL.len() - "{stream}".len(), 60);
    assert!(
        IdentityRuntimeConfig::from_controller_config_and_env(
            &base_ctrl,
            base_env(&[("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID_TEMPLATE", LONG_TPL,)]),
        )
        .is_ok(),
        "60-char custom clientIdTemplate must remain accepted when hostServices is empty"
    );
    assert!(
        IdentityRuntimeConfig::from_controller_config_and_env(
            &base_ctrl,
            base_env(&[
                ("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID_TEMPLATE", LONG_TPL,),
                (
                    "WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON",
                    r#"[{"alias":"very-long-host-service-alias-012","audience":"mod-long-api"}]"#,
                ),
            ]),
        )
        .is_err(),
        "custom clientIdTemplate + host-service alias exceeding 128 chars must be refused"
    );

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn d12_fgap_v2_desired_set_group_pruning_preserves_b3a_b4_subgroups_and_denylist() {
    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-d12-1", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("d12-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.werkhof.example.org";
    let app_domain = "apps.werkhof.example.org";

    let server = MockKeycloakServer::start(
        "werkhof-d12",
        "workspace-controller-d12",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    server.seed_stream_realm_group_parent("werkhof", "alpha");
    for path in [
        "/werkhof/alpha/betriebsrat",
        "/werkhof/alpha/sbv",
        "/werkhof/alpha/jav",
        "/werkhof/alpha/governance",
        "/werkhof/alpha/systemverwaltung",
        "/werkhof/alpha/legacy-analyst",
        "/werkhof/alpha/old-operator",
        "/werkhof/alpha/nested-parent",
        "/werkhof/alpha/nested-parent/child",
        "/forgejo",
        "/realm-management",
    ] {
        server.seed_realm_group(path);
    }

    let ctrl_jwt =
        make_controller_sa_jwt(&ctrl_key, host_issuer, &server.realm_issuer(), "d12-001");
    let sa_path = write_temp_sa_token("ws-d12-prune", &ctrl_jwt);
    let mut cfg = server.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.app_domain = Some(app_domain.to_owned());
    cfg.factory_name = Some("werkhof".to_owned());
    cfg.group_scheme = CANONICAL_REALM_GROUP_SCHEME.to_owned();
    assert!(
        cfg.prune_stale_realm_groups,
        "D-12 pruning defaults to true"
    );

    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    let alpha = StreamName::parse("alpha").unwrap();
    let target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_applications(true)
        .with_application_roles(vec!["admin".to_owned(), "operator".to_owned()]);

    // 1. Blast-radius cap guard: when 2 stale groups exist (`legacy-analyst`, `old-operator`)
    //    and max_group_prunes_per_pass == 1, MUST fail closed with ZERO deletions!
    let mut capped_cfg = cfg.clone();
    capped_cfg.max_group_prunes_per_pass = 1;
    let capped_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(capped_cfg).unwrap(),
    );
    let cap_err = capped_reconciler
        .reconcile_stream(&target)
        .await
        .unwrap_err();
    assert_eq!(cap_err.code(), "identity-admin-api-failed");
    assert_eq!(
        server.metrics().group_deletes,
        0,
        "blast-radius cap breach must abort BEFORE deleting any group"
    );
    assert!(server.has_group_path("/werkhof/alpha/legacy-analyst"));
    assert!(server.has_group_path("/werkhof/alpha/old-operator"));

    // 2. Normal D-12 desired-set pass: creates `operator`, prunes ONLY stale non-B3A/non-B4
    //    leaf groups (`legacy-analyst`, `old-operator`), and NEVER deletes B3A, B4, platform,
    //    non-leaf subgroups, `/forgejo`, or `/realm-management`.
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        KeycloakIdentityAdapter::new(cfg.clone()).unwrap(),
    );
    let outcome = reconciler.reconcile_stream(&target).await.unwrap();
    assert!(matches!(
        outcome.action,
        ReconcileAction::Created | ReconcileAction::Updated
    ));

    let children = server.get_child_group_names("werkhof", "alpha");
    assert!(
        children.contains("operator"),
        "desired role must be created"
    );
    assert!(
        !children.contains("legacy-analyst"),
        "stale non-B3A group must be pruned"
    );
    assert!(
        !children.contains("old-operator"),
        "stale non-B3A group must be pruned"
    );
    for preserved in [
        "admin",
        "gitops",
        "lead",
        "governance",
        "systemverwaltung",
        "betriebsrat",
        "sbv",
        "jav",
        "nested-parent",
    ] {
        assert!(
            children.contains(preserved),
            "protected or non-leaf group `{preserved}` must never be pruned"
        );
    }
    assert!(server.has_group_path("/werkhof/alpha/nested-parent/child"));
    assert!(server.has_group_path("/forgejo"));
    assert!(server.has_group_path("/realm-management"));
    assert_eq!(
        server
            .metrics()
            .deleted_group_paths
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "/werkhof/alpha/legacy-analyst".to_owned(),
            "/werkhof/alpha/old-operator".to_owned(),
        ])
    );

    // 3. Re-running with same desired set is strictly idempotent (`Unchanged`, zero extra deletes).
    let deletes_before = server.metrics().group_deletes;
    assert_eq!(
        reconciler.reconcile_stream(&target).await.unwrap().action,
        ReconcileAction::Unchanged
    );
    assert_eq!(server.metrics().group_deletes, deletes_before);

    // 4. Opting out via `prune_stale_realm_groups = false` preserves stale groups cleanly.
    server.seed_realm_group("/werkhof/alpha/extra-keep");
    let mut no_prune_cfg = cfg;
    no_prune_cfg.prune_stale_realm_groups = false;
    let no_prune_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        KeycloakIdentityAdapter::new(no_prune_cfg).unwrap(),
    );
    let _ = no_prune_reconciler.reconcile_stream(&target).await.unwrap();
    assert!(server.has_group_path("/werkhof/alpha/extra-keep"));
    assert_eq!(server.metrics().group_deletes, deletes_before);

    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[tokio::test]
async fn d12_live_e_auth_spiffe_mtls_group_projection_sync_and_fail_closed_guards() {
    use workspace_controller::gate::{AsyncTlsServerStream, verify_exact_spiffe_uri_san};
    use workspace_controller::identity::HttpKernelAuthorityProjectionClient;
    use workspace_controller::kernel_transport::{HttpKernelTransport, KernelTransportConfig};

    #[derive(Clone)]
    struct MockDirectoryReply {
        status_line: &'static str,
        header_auth_epoch: Option<u64>,
        body: Value,
    }

    let tmp_pki = common::TempDirGuard::new("d12-eauth-spiffe");
    let server_spiffe = "spiffe://werkhof.example.org/kernel/node";
    let client_spiffe =
        "spiffe://werkhof.example.org/ns/workspace-controller/sa/workspace-controller-sa";
    let pki = common::EphemeralSpiffePki::generate("Werkhof Test CA", server_spiffe, client_spiffe);
    let server_tls_cfg = pki.build_tls13_mtls_server_config();

    let next_reply: Arc<Mutex<MockDirectoryReply>> = Arc::new(Mutex::new(MockDirectoryReply {
        status_line: "200 OK",
        header_auth_epoch: Some(7),
        body: json!({
            "schema_version": "kernel-authority-directory/v1",
            "factory": "werkhof",
            "auth_epoch": 7,
            "policy_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "ledger_merkle_root": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "reference_date": "2026-12-03",
            "group_scheme": "/{factory}/{stream}/{role}",
            "longest_term": 365,
            "self_only": false,
            "streams": ["alpha"],
            "emergency_subjects": [],
            "units": [],
            "sod_rules": [],
            "roles": [
                {"role": "operator", "stream": "alpha", "group_path": "/werkhof/alpha/operator", "bucket": "B2_Discretionary"},
                {"role": "reviewer", "stream": "alpha", "group_path": "/werkhof/alpha/reviewer", "bucket": "B2_Discretionary"},
                {"role": "betriebsrat", "stream": "alpha", "group_path": "/werkhof/alpha/betriebsrat", "bucket": "B3A_ElectedStatutory", "statutory_partition": "betriebsrat"},
                {"role": "sbv", "stream": "alpha", "group_path": "/werkhof/alpha/sbv", "bucket": "B3A_ElectedStatutory", "statutory_partition": "sbv"},
                {"role": "jav", "stream": "alpha", "group_path": "/werkhof/alpha/jav", "bucket": "B3A_ElectedStatutory", "statutory_partition": "jav"},
                {"role": "custom-b3a", "stream": "alpha", "group_path": "/werkhof/alpha/custom-b3a", "bucket": "B3A_ElectedStatutory", "statutory_partition": "betriebsrat"},
                {"role": "admin", "stream": "alpha", "group_path": "/werkhof/alpha/admin", "bucket": "B4_Tier0ControlPlane"},
                {"role": "custom-b4", "stream": "alpha", "group_path": "/werkhof/alpha/custom-b4", "bucket": "B4_Tier0ControlPlane"}
            ],
            "accounts": [
                {
                    "account": "alice-sub",
                    "self": false,
                    "human": true,
                    "tier0_dedicated": false,
                    "home_unit": "werkstatt-nord",
                    "units": ["werkstatt-nord"],
                    "active_b3a_partitions": ["betriebsrat"],
                    "memberships": [
                        {"role": "operator", "stream": "alpha", "group_path": "/werkhof/alpha/operator", "bucket": "B2_Discretionary"},
                        {"role": "betriebsrat", "stream": "alpha", "group_path": "/werkhof/alpha/betriebsrat", "bucket": "B3A_ElectedStatutory"},
                        {"role": "admin", "stream": "alpha", "group_path": "/werkhof/alpha/admin", "bucket": "B4_Tier0ControlPlane"},
                        {"role": "custom-b3a", "stream": "alpha", "group_path": "/werkhof/alpha/custom-b3a", "bucket": "B3A_ElectedStatutory"},
                        {"role": "custom-b4", "stream": "alpha", "group_path": "/werkhof/alpha/custom-b4", "bucket": "B4_Tier0ControlPlane"}
                    ]
                },
                {
                    "account": "carol-sub",
                    "idp_subject": "carol-sub",
                    "self": false,
                    "human": false,
                    "tier0_dedicated": false,
                    "units": [],
                    "memberships": [
                        {"role": "reviewer", "stream": "alpha", "group_path": "/werkhof/alpha/reviewer", "bucket": "B2_Discretionary"}
                    ]
                }
            ]
        }),
    }));
    type ObservedDirRequest = (String, String, BTreeMap<String, String>);
    let observed_requests: Arc<Mutex<Vec<ObservedDirRequest>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kernel_addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let reply_state = Arc::clone(&next_reply);
    let req_log = Arc::clone(&observed_requests);
    let expected_client_id = client_spiffe.to_owned();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { continue };
                    let tls_cfg = Arc::clone(&server_tls_cfg);
                    let reply_state = Arc::clone(&reply_state);
                    let req_log = Arc::clone(&req_log);
                    let expected_client_id = expected_client_id.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, tls_cfg).await else { return };
                        let peer_certs = tls.peer_certificates().unwrap_or(&[]);
                        assert!(
                            verify_exact_spiffe_uri_san(&peer_certs[0], &expected_client_id).is_ok(),
                            "mock kernel must verify exact client SPIFFE URI SAN"
                        );
                        let Ok((method, path, headers, _body)) = common::read_tls_http1_request(&mut tls).await else { return };
                        assert!(
                            !headers.contains_key("authorization"),
                            "K2 violation: SPIFFE mTLS kernel request must carry zero Authorization header"
                        );
                        req_log.lock().unwrap().push((method, path, headers));
                        let rep = reply_state.lock().unwrap().clone();
                        let body_bytes = serde_json::to_vec(&rep.body).unwrap();
                        let mut head = format!(
                            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                            rep.status_line,
                            body_bytes.len()
                        );
                        if let Some(ep) = rep.header_auth_epoch {
                            head.push_str(&format!("X-Nexus-Auth-Epoch: {ep}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = tls.write_all_plaintext(head.as_bytes()).await;
                        let _ = tls.write_all_plaintext(&body_bytes).await;
                        tls.shutdown().await;
                    });
                }
            }
        }
    });

    let spiffe_cfg = pki.client_spiffe_config(tmp_pki.path(), client_spiffe, server_spiffe);
    let kcfg = KernelTransportConfig::spiffe_mtls(
        format!("https://127.0.0.1:{}", kernel_addr.port()),
        spiffe_cfg,
        Duration::from_secs(4),
    )
    .unwrap();
    let transport = HttpKernelTransport::from_config(&kcfg).unwrap();
    let projection_client = Arc::new(HttpKernelAuthorityProjectionClient::new(transport));

    let ctrl_key = TestRsaKeypair::from_prime_offsets("ctrl-eauth-1", KEY_PAIR_CONTROLLER);
    let key_a = TestRsaKeypair::from_prime_offsets("eauth-alpha-k1", KEY_PAIR_STREAM_A_V1);
    let host_issuer = "https://kubernetes.default.svc.cluster.local";
    let entry_domain = "streams.werkhof.example.org";
    let app_domain = "apps.werkhof.example.org";
    let kc = MockKeycloakServer::start(
        "werkhof-eauth",
        "workspace-controller-eauth",
        &ctrl_key,
        host_issuer,
        false,
    )
    .await;
    kc.seed_stream_realm_group_parent("werkhof", "alpha");
    for path in [
        "/werkhof/alpha/operator",
        "/werkhof/alpha/retired-role",
        "/werkhof/alpha/betriebsrat",
        "/werkhof/alpha/sbv",
        "/werkhof/alpha/jav",
        "/werkhof/alpha/custom-b3a",
        "/werkhof/alpha/custom-b4",
        "/werkhof/alpha/governance",
        "/forgejo",
    ] {
        kc.seed_realm_group(path);
    }
    kc.seed_user("uid-alice", "alice-sub");
    kc.seed_user("uid-bob", "bob-sub");
    kc.seed_user("uid-carol", "carol-sub");
    kc.seed_user("uid-br-chair", "br-chair");

    kc.add_user_to_group_path("/werkhof/alpha/operator", "uid-bob");
    kc.add_user_to_group_path("/werkhof/alpha/betriebsrat", "uid-br-chair");
    kc.add_user_to_group_path("/werkhof/alpha/custom-b3a", "uid-br-chair");
    kc.add_user_to_group_path("/werkhof/alpha/admin", "uid-bob");
    kc.add_user_to_group_path("/werkhof/alpha/custom-b4", "uid-bob");

    let ctrl_jwt = make_controller_sa_jwt(&ctrl_key, host_issuer, &kc.realm_issuer(), "eauth-001");
    let sa_path = write_temp_sa_token("ws-d12-eauth", &ctrl_jwt);
    let mut cfg = kc.adapter_config(sa_path.clone(), StreamClientIdTemplate::default());
    cfg.app_domain = Some(app_domain.to_owned());
    cfg.factory_name = Some("werkhof".to_owned());
    cfg.kernel_audience = Some("werkhof-kernel".to_owned());
    cfg.group_scheme = CANONICAL_REALM_GROUP_SCHEME.to_owned();
    cfg.e_auth_sync_enabled = true;

    let adapter = KeycloakIdentityAdapter::new(cfg.clone())
        .unwrap()
        .with_authority_projection_source(Arc::clone(&projection_client) as Arc<_>);
    let fetcher = MapJwksFetcher::default();
    fetcher.set_keys("alpha", &[&key_a]);
    let reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher.clone(),
        adapter,
    );
    let alpha = StreamName::parse("alpha").unwrap();
    let target = StreamIdentityTarget::new(alpha.clone(), Lifecycle::Active)
        .with_uses_kernel(true)
        .with_applications(true)
        .with_application_roles(vec![
            "admin".to_owned(),
            "operator".to_owned(),
            "reviewer".to_owned(),
        ]);

    // 1. Live e_auth sync pass over real TLS 1.3 SPIFFE mTLS:
    let outcome = reconciler.reconcile_stream(&target).await.unwrap();
    assert!(matches!(
        outcome.action,
        ReconcileAction::Created | ReconcileAction::Updated
    ));

    {
        let reqs = observed_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].0, "POST");
        assert_eq!(reqs[0].1, "/v1/authority/directory");
    }

    assert!(!kc.has_group_path("/werkhof/alpha/retired-role"));
    assert!(kc.has_group_path("/werkhof/alpha/reviewer"));
    assert_eq!(
        kc.get_group_member_ids("/werkhof/alpha/operator"),
        BTreeSet::from(["uid-alice".to_owned()]),
        "alice added and stale bob removed from managed non-B3A group `operator`"
    );
    assert_eq!(
        kc.get_group_member_ids("/werkhof/alpha/reviewer"),
        BTreeSet::from(["uid-carol".to_owned()]),
        "carol added to managed non-B3A group `reviewer`"
    );

    for protected_path in [
        "/werkhof/alpha/betriebsrat",
        "/werkhof/alpha/sbv",
        "/werkhof/alpha/jav",
        "/werkhof/alpha/custom-b3a",
        "/werkhof/alpha/admin",
        "/werkhof/alpha/gitops",
        "/werkhof/alpha/lead",
        "/werkhof/alpha/governance",
        "/werkhof/alpha/custom-b4",
        "/forgejo",
    ] {
        assert!(
            kc.has_group_path(protected_path),
            "{protected_path} must never be pruned"
        );
        assert!(
            !kc.metrics()
                .membership_touched_group_paths
                .iter()
                .any(|p| p == protected_path),
            "protected group `{protected_path}` memberships must NEVER be mutated by e_auth sync"
        );
    }
    assert_eq!(
        kc.get_group_member_ids("/werkhof/alpha/betriebsrat"),
        BTreeSet::from(["uid-br-chair".to_owned()])
    );
    assert_eq!(
        kc.get_group_member_ids("/werkhof/alpha/custom-b3a"),
        BTreeSet::from(["uid-br-chair".to_owned()])
    );
    assert_eq!(
        kc.get_group_member_ids("/werkhof/alpha/admin"),
        BTreeSet::from(["uid-bob".to_owned()])
    );
    assert_eq!(
        kc.get_group_member_ids("/werkhof/alpha/custom-b4"),
        BTreeSet::from(["uid-bob".to_owned()])
    );

    // 2. Subsequent pass sends monotonic `X-Nexus-Min-Epoch: 7` header and fails closed on
    //    rollback, header/body mismatch, self_only, or empty accounts!
    kc.seed_realm_group("/werkhof/alpha/should-not-prune-on-error");
    let deletes_before = kc.metrics().group_deletes;
    let member_removes_before = kc.metrics().group_member_removes;

    let fail_closed_replies = vec![
        (
            "auth-epoch-rollback",
            MockDirectoryReply {
                status_line: "200 OK",
                header_auth_epoch: Some(6),
                body: json!({
                    "schema_version": "kernel-authority-directory/v1",
                    "factory": "werkhof",
                    "auth_epoch": 6,
                    "self_only": false,
                    "roles": [{"role": "operator", "stream": "alpha", "bucket": "B2_Discretionary"}],
                    "accounts": [{"account": "alice-sub", "memberships": [{"role": "operator", "stream": "alpha"}]}]
                }),
            },
        ),
        (
            "header-body-epoch-mismatch",
            MockDirectoryReply {
                status_line: "200 OK",
                header_auth_epoch: Some(9),
                body: json!({
                    "schema_version": "kernel-authority-directory/v1",
                    "factory": "werkhof",
                    "auth_epoch": 8,
                    "self_only": false,
                    "roles": [{"role": "operator", "stream": "alpha", "bucket": "B2_Discretionary"}],
                    "accounts": [{"account": "alice-sub", "memberships": [{"role": "operator", "stream": "alpha"}]}]
                }),
            },
        ),
        (
            "self-only-non-authoritative",
            MockDirectoryReply {
                status_line: "200 OK",
                header_auth_epoch: Some(8),
                body: json!({
                    "schema_version": "kernel-authority-directory/v1",
                    "factory": "werkhof",
                    "auth_epoch": 8,
                    "self_only": true,
                    "roles": [{"role": "operator", "stream": "alpha", "bucket": "B2_Discretionary"}],
                    "accounts": [{"account": "alice-sub", "memberships": [{"role": "operator", "stream": "alpha"}]}]
                }),
            },
        ),
        (
            "empty-accounts-against-non-empty-groups",
            MockDirectoryReply {
                status_line: "200 OK",
                header_auth_epoch: Some(8),
                body: json!({
                    "schema_version": "kernel-authority-directory/v1",
                    "factory": "werkhof",
                    "auth_epoch": 8,
                    "self_only": false,
                    "roles": [{"role": "operator", "stream": "alpha", "bucket": "B2_Discretionary"}],
                    "accounts": []
                }),
            },
        ),
    ];

    for (label, reply) in fail_closed_replies {
        *next_reply.lock().unwrap() = reply;
        let err = reconciler.reconcile_stream(&target).await.unwrap_err();
        assert!(!err.code().is_empty(), "{label} must fail closed");
        assert_eq!(
            kc.metrics().group_deletes,
            deletes_before,
            "{label} must perform ZERO group deletions"
        );
        assert_eq!(
            kc.metrics().group_member_removes,
            member_removes_before,
            "{label} must perform ZERO membership removals"
        );
        assert!(kc.has_group_path("/werkhof/alpha/should-not-prune-on-error"));
    }

    {
        let reqs = observed_requests.lock().unwrap();
        assert!(
            reqs.iter()
                .skip(1)
                .any(|(_, _, hdrs)| hdrs.get("x-nexus-min-epoch").map(String::as_str) == Some("7")),
            "controller must send monotonic X-Nexus-Min-Epoch header on subsequent directory syncs"
        );
    }

    // 3. Blast-radius cap on membership prunes (`max_membership_prunes_per_pass = 1` when 2 stale
    //    members exist in `operator`) MUST fail closed with ZERO membership removals!
    kc.add_user_to_group_path("/werkhof/alpha/operator", "uid-bob");
    kc.add_user_to_group_path("/werkhof/alpha/operator", "uid-carol");
    *next_reply.lock().unwrap() = MockDirectoryReply {
        status_line: "200 OK",
        header_auth_epoch: Some(8),
        body: json!({
            "schema_version": "kernel-authority-directory/v1",
            "factory": "werkhof",
            "auth_epoch": 8,
            "self_only": false,
            "roles": [{"role": "operator", "stream": "alpha", "bucket": "B2_Discretionary"}],
            "accounts": [{"account": "alice-sub", "memberships": [{"role": "operator", "stream": "alpha"}]}]
        }),
    };
    let mut member_cap_cfg = cfg;
    member_cap_cfg.max_membership_prunes_per_pass = 1;
    let member_cap_adapter = KeycloakIdentityAdapter::new(member_cap_cfg)
        .unwrap()
        .with_authority_projection_source(Arc::clone(&projection_client) as Arc<_>);
    let member_cap_reconciler = IdentityReconciler::new(
        IdentityReconcilerConfig::new(entry_domain).unwrap(),
        fetcher,
        member_cap_adapter,
    );
    let mcap_err = member_cap_reconciler
        .reconcile_stream(&target)
        .await
        .unwrap_err();
    assert_eq!(mcap_err.code(), "identity-admin-api-failed");
    assert_eq!(
        kc.metrics().group_member_removes,
        member_removes_before,
        "membership prune blast-radius cap must abort BEFORE removing any member"
    );

    let _ = stop_tx.send(());
    let _ = fs::remove_dir_all(sa_path.parent().unwrap());
}

#[test]
fn d12_runtime_config_env_vars_and_standalone_e_auth_fail_closed() {
    use workspace_controller::serve::ServeSubsystemsConfig;

    let ctrl_cfg = ControllerConfig {
        namespace: DnsLabel::parse("ws-ctrl", "namespace").unwrap(),
        lease_name: DnsLabel::parse("ws-lease", "leaseName").unwrap(),
        holder_identity: "d12-env-replica".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 1,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint: None,
        otel_service_name: "d12-test".to_owned(),
        otel_headers: Redacted::new(Vec::new()),
        installation_name: Some(DnsLabel::parse("d12-inst", "installationName").unwrap()),
        webhook_hmac_secret: None,
    };

    let base_env = |extra: &[(&'static str, &'static str)]| {
        let mut map = BTreeMap::from([
            (
                "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL",
                "https://id.werkhof.example.org/admin/realms/werkhof",
            ),
            (
                "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
                "https://id.werkhof.example.org/realms/werkhof",
            ),
            (
                "WORKSPACE_CONTROLLER_LABEL_PREFIX",
                "ws.werkhof.example.org",
            ),
            (
                "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
                "streams.werkhof.example.org",
            ),
            (
                "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
                "workspace-controller",
            ),
        ]);
        for &(k, v) in extra {
            map.insert(k, v);
        }
        move |k: &str| map.get(k).map(|v| (*v).to_owned())
    };

    let parsed = IdentityRuntimeConfig::from_controller_config_and_env(
        &ctrl_cfg,
        base_env(&[
            ("WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS", "false"),
            (
                "WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS",
                "100",
            ),
            ("WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED", "true"),
            (
                "WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS",
                "500",
            ),
        ]),
    )
    .unwrap()
    .unwrap();
    assert!(!parsed.keycloak().prune_stale_realm_groups);
    assert_eq!(parsed.keycloak().max_group_prunes_per_pass, 100);
    assert!(parsed.keycloak().e_auth_sync_enabled);
    assert_eq!(parsed.keycloak().max_membership_prunes_per_pass, 500);

    for (bad, expected_substr) in [
        (
            ("WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS", "maybe"),
            "boolean",
        ),
        (
            (
                "WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS",
                "0",
            ),
            "1..=100",
        ),
        (
            (
                "WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS",
                "101",
            ),
            "1..=100",
        ),
        (
            ("WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED", "yes"),
            "boolean",
        ),
        (
            (
                "WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS",
                "0",
            ),
            "1..=500",
        ),
        (
            (
                "WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS",
                "501",
            ),
            "1..=500",
        ),
    ] {
        let err =
            IdentityRuntimeConfig::from_controller_config_and_env(&ctrl_cfg, base_env(&[bad]))
                .unwrap_err();
        assert!(
            err.to_string().contains(expected_substr),
            "expected fail-closed config rejection `{expected_substr}` for {bad:?}, got `{err}`"
        );
    }

    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(
            &ctrl_cfg,
            base_env(&[("WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED", "true")]),
        )
        .is_err(),
        "standalone mode must fail closed when WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED=true"
    );
}
