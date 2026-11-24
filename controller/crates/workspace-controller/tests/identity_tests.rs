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
    ATTR_ACCESS_TOKEN_LIFESPAN, ATTR_PKCE_CODE_CHALLENGE_METHOD, ATTR_WORKSPACE_CLIENT_ROLE,
    CLIENT_ROLE_HUMAN_LOGIN, DEFAULT_GROUP_CLAIM, DEFAULT_LOGIN_REDIRECT_URIS, IdentityAdapter,
    IdentityError, IdentityLeaderWorker, IdentityReconciler, IdentityReconcilerConfig,
    IdentityTrigger, KeycloakAdapterConfig, KeycloakIdentityAdapter,
    LOGIN_ACCESS_TOKEN_LIFESPAN_SECS, LOGIN_DEFAULT_CLIENT_SCOPE, LOGIN_PKCE_METHOD,
    MAPPER_STREAM_AUDIENCE, MAPPER_STREAM_GROUPS, MAPPER_STREAM_HUMAN, PublicJwks,
    RFC7523_JWT_BEARER_ASSERTION_TYPE, ReconcileAction, StreamClientIdTemplate,
    StreamIdentitySource, StreamIdentityTarget, StreamSaIssuer, UpsertOutcome,
    VirtualClusterTlsPolicy, VirtualJwksFetcher, fetch_jwks_from_kubeconfig_yaml, seed_access,
    send_access_changes,
};
use workspace_controller::leader::{LeaseStore, LeaseStoreError};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::serve::run_serve_with_worker;
use workspace_model::config::{ControllerConfig, LogLevel};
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

    fn sign_rs256_jwt(&self, claims: &Value) -> String {
        let header = json!({
            "alg": "RS256",
            "kid": self.kid,
            "typ": "JWT",
        });
        let header_b64 = b64url_encode(serde_json::to_string(&header).unwrap().as_bytes());
        let payload_b64 = b64url_encode(serde_json::to_string(claims).unwrap().as_bytes());
        let signing_input = format!("{header_b64}.{payload_b64}");

        let em = emsa_pkcs1_v15_sha256(signing_input.as_bytes(), self.modulus_bytes);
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
        let sig_b64 = b64url_encode(&s.to_be_bytes_padded(self.modulus_bytes));
        format!("{signing_input}.{sig_b64}")
    }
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
    saw_client_secret_param: bool,
    saw_secret_field_in_client_write: bool,
}

struct MockKeycloakState {
    realm: String,
    realm_issuer_url: String,
    controller_client_id: String,
    controller_public_jwks: PublicJwks,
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
    valid_admin_tokens: Vec<String>,
    next_token_seq: u64,
    next_client_uuid_seq: u64,
    next_mapper_uuid_seq: u64,
    clients: BTreeMap<String, Map<String, Value>>,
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
            expected_controller_issuer: expected_controller_issuer.into(),
            global_issuer_fault,
            force_next_admin_401: false,
            omit_mappers_in_client_list: false,
            valid_admin_tokens: Vec::new(),
            next_token_seq: 1,
            next_client_uuid_seq: 1,
            next_mapper_uuid_seq: 1,
            clients: BTreeMap::new(),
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
        if form.get("grant_type").map(String::as_str) != Some("client_credentials")
            || form.get("client_assertion_type").map(String::as_str)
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

        // Workload: identity provider by issuer, then client by (alias, subject).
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
                st.clients
                    .values()
                    .find(|c| {
                        let attrs = c.get("attributes").and_then(Value::as_object);
                        let attr = |k: &str| attrs.and_then(|a| a.get(k)).and_then(Value::as_str);
                        c.get("enabled").and_then(Value::as_bool) == Some(true)
                            && attr("jwt.credential.issuer") == Some(alias)
                            && attr("jwt.credential.sub") == Some(sub)
                    })
                    .cloned()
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

    if method == "GET" && path == client_scopes_path {
        return (
            "200 OK",
            Value::Array(
                MOCK_REALM_SCOPES
                    .iter()
                    .map(|(id, name)| json!({"id": id, "name": name, "protocol": "openid-connect"}))
                    .collect(),
            )
            .to_string(),
        );
    }

    if method == "GET" && path == clients_prefix {
        st.metrics.admin_lookups += 1;
        let qp = parse_form_urlencoded(query);
        let filter_id = qp.get("clientId").map(String::as_str);
        let omit_mappers = st.omit_mappers_in_client_list;
        let items: Vec<Value> = st
            .clients
            .values()
            .filter(|c| match filter_id {
                None => true,
                Some(target_id) => c.get("clientId").and_then(Value::as_str) == Some(target_id),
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

fn scope_id_for_name(name: &str) -> String {
    MOCK_REALM_SCOPES
        .iter()
        .find(|(_, n)| *n == name)
        .map_or_else(|| format!("kc-scope-{name}"), |(id, _)| (*id).to_owned())
}

fn scope_name_for_id(scope_id: &str) -> Option<&'static str> {
    MOCK_REALM_SCOPES
        .iter()
        .find(|(id, _)| *id == scope_id)
        .map(|(_, name)| *name)
}

/// `/clients/{id}/protocol-mappers/models` and `/clients/{id}/{default,optional}-client-scopes`
/// sub-resource routes matching Keycloak 26.8.2.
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
                .map(|n| json!({"id": scope_id_for_name(&n), "name": n}))
                .collect();
            return ("200 OK", Value::Array(items).to_string());
        }
        if let Some(raw_scope_id) = sub_path.strip_prefix(&format!("{prefix}/")) {
            let scope_id = url_decode(raw_scope_id);
            let Some(scope_name) = scope_name_for_id(&scope_id) else {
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
                    if !vec.iter().any(|v| v.as_str() == Some(scope_name)) {
                        vec.push(Value::String(scope_name.to_owned()));
                    }
                    st.metrics.scope_adds += 1;
                    return ("204 No Content", String::new());
                }
                "DELETE" => {
                    vec.retain(|v| v.as_str() != Some(scope_name));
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
        .send(IdentityTrigger::Stream(
            StreamIdentityTarget::new(zeta.clone(), Lifecycle::Active).with_access_revision("rv-2"),
        ))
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
        Some(IdentityTrigger::Stream(active(&zeta, "rv-2")))
    );

    // A lifecycle change (here detach) is sent at once as well.
    let detached = StreamIdentityTarget::new(eta.clone(), Lifecycle::Detached);
    source.set(vec![active(&zeta, "rv-2"), detached.clone()]);
    assert_eq!(
        next_trigger(&mut trigger_rx).await,
        Some(IdentityTrigger::Stream(detached))
    );

    // A new Stream is sent, a Stream no longer listed is one removal.
    source.set(vec![active(&theta, "rv-1"), active(&zeta, "rv-2")]);
    assert_eq!(
        next_trigger(&mut trigger_rx).await,
        Some(IdentityTrigger::Stream(active(&theta, "rv-1")))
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
            .upsert_stream_client_jwks(&stream, &issuer, &jwks)
            .await
            .unwrap(),
        UpsertOutcome::Created
    );
    assert_eq!(
        adapter
            .upsert_stream_client_jwks(&stream, &issuer, &jwks)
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
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::ACCEPT, "application/json");
        if let Some(token) = bearer {
            request = request.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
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
        let form: Vec<String> = fields
            .iter()
            .map(|(k, v)| format!("{k}={}", url_encode(v)))
            .collect();
        self.send(
            http::Method::POST,
            &format!("/realms/{realm}/protocol/openid-connect/token"),
            None,
            "application/x-www-form-urlencoded",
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
        let target = StreamIdentityTarget::new(stream.clone(), lifecycle);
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
