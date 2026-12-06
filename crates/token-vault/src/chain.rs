use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use gateway_core::{UnixSecs, clamp_expiry_secs, hex_encode_lower};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::refined::{CredentialId, OutboundUrl, canonical_sha256, safe_mono_add};
use crate::sealed::{SealedError, SealedFile};
use crate::secret::{
    Access, ExposeWitness, Refresh, Secret, SecretError, VaultKey, random_key_bytes,
};
use crate::spec::{EndpointMode, OAuthCommon};

pub(crate) const VAULT_VERSION: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EndpointsSummary {
    pub issuer: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    pub registration_endpoint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PinnedEndpoints {
    pub(crate) issuer: Option<String>,
    pub(crate) authorization_endpoint: OutboundUrl,
    pub(crate) token_endpoint: OutboundUrl,
    #[serde(default)]
    pub(crate) revocation_endpoint: Option<OutboundUrl>,
    #[serde(default)]
    pub(crate) registration_endpoint: Option<OutboundUrl>,
    #[serde(default)]
    pub(crate) iss_param_supported: bool,
}

impl PinnedEndpoints {
    pub(crate) fn from_explicit(c: &OAuthCommon) -> Option<Self> {
        let EndpointMode::Explicit {
            auth_url,
            token_url,
            revocation_url,
            registration_url,
        } = c.endpoint_mode()?
        else {
            return None;
        };
        Some(Self {
            issuer: None,
            authorization_endpoint: auth_url.clone(),
            token_endpoint: token_url.clone(),
            revocation_endpoint: revocation_url.cloned(),
            registration_endpoint: registration_url.cloned(),
            iss_param_supported: false,
        })
    }
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        canonical_sha256(b"oauth-broker/endpoints/v2", self)
    }
    pub(crate) fn fingerprint_hex(&self) -> String {
        hex_encode_lower(&self.fingerprint())
    }
    pub(crate) fn summary(&self) -> EndpointsSummary {
        let s = |u: &Option<OutboundUrl>| u.as_ref().map(|x| x.as_str().to_owned());
        EndpointsSummary {
            issuer: self.issuer.clone(),
            authorization_endpoint: self.authorization_endpoint.as_str().to_owned(),
            token_endpoint: self.token_endpoint.as_str().to_owned(),
            revocation_endpoint: s(&self.revocation_endpoint),
            registration_endpoint: s(&self.registration_endpoint),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegisteredClient {
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Issuer {
    pub(crate) endpoints: PinnedEndpoints,
    pub(crate) registration: Option<RegisteredClient>,
}

impl Issuer {
    /// True when two issuers share the same token endpoint and client registration,
    /// where RFC 7009 §2.1 revocation of an older token may revoke the entire grant (e.g. Google).
    pub(crate) fn same_grant_scope(&self, other: &Issuer) -> bool {
        self.endpoints.token_endpoint == other.endpoints.token_endpoint
            && self.registration.as_ref().map(|r| &r.client_id)
                == other.registration.as_ref().map(|r| &r.client_id)
    }
}

/// Active OAuth grant (`!Clone` because `Secret<Refresh>` is linear).
#[derive(Debug)]
pub(crate) struct Grant {
    pub(crate) access: Arc<Secret<Access>>,
    pub(crate) expires_at: Option<u64>,
    pub(crate) expires_mono: Option<Instant>,
    pub(crate) lifetime_secs: Option<u64>,
    pub(crate) token_gen: u64,
    pub(crate) refresh: Option<Secret<Refresh>>,
}

#[derive(Debug)]
pub(crate) enum RevokeSecret {
    Access(Arc<Secret<Access>>),
    Refresh(Secret<Refresh>),
}

#[derive(Debug)]
pub(crate) struct RevokeItem {
    pub(crate) issuer: Arc<Issuer>,
    pub(crate) token: RevokeSecret,
}

/// Linear bag of displaced tokens that MUST be scheduled for RFC 7009 revocation.
#[must_use]
#[derive(Debug, Default)]
pub(crate) struct Displaced(pub(crate) Vec<RevokeItem>);

impl Displaced {
    pub(crate) fn from_grant(iss: Arc<Issuer>, g: Grant) -> Self {
        Self::from_parts(iss, Some(g.access), g.refresh)
    }
    pub(crate) fn from_parts(
        iss: Arc<Issuer>,
        acc: Option<Arc<Secret<Access>>>,
        refr: Option<Secret<Refresh>>,
    ) -> Self {
        let mut v = Vec::with_capacity(2);
        if let Some(r) = refr {
            let token = RevokeSecret::Refresh(r);
            v.push(RevokeItem {
                issuer: Arc::clone(&iss),
                token,
            });
        }
        if let Some(a) = acc {
            let token = RevokeSecret::Access(a);
            v.push(RevokeItem { issuer: iss, token });
        }
        Self(v)
    }
}

/// Dependent 3-stage telescope: a `Grant` cannot exist outside the `Issuer` that minted it.
#[derive(Debug)]
pub(crate) enum Chain {
    Unpinned,
    Pinned(Box<PinnedEndpoints>),
    Registered(Arc<Issuer>),
    Granted(Arc<Issuer>, Grant),
}

impl Chain {
    pub(crate) fn endpoints(&self) -> Option<&PinnedEndpoints> {
        match self {
            Self::Unpinned => None,
            Self::Pinned(ep) => Some(ep),
            Self::Registered(i) | Self::Granted(i, _) => Some(&i.endpoints),
        }
    }
    pub(crate) fn registration(&self) -> Option<&RegisteredClient> {
        match self {
            Self::Registered(i) | Self::Granted(i, _) => i.registration.as_ref(),
            _ => None,
        }
    }
    pub(crate) fn grant(&self) -> Option<&Grant> {
        match self {
            Self::Granted(_, g) => Some(g),
            _ => None,
        }
    }
    pub(crate) fn grant_mut(&mut self) -> Option<&mut Grant> {
        match self {
            Self::Granted(_, g) => Some(g),
            _ => None,
        }
    }
    /// Clears Stage 3 while preserving Stage 1 & 2 identically for `Revoke` and `InvalidGrant`.
    pub(crate) fn clear_grant(self) -> (Self, Displaced) {
        match self {
            Self::Granted(i, g) => {
                let d = Displaced::from_grant(Arc::clone(&i), g);
                (Self::Registered(i), d)
            }
            other => (other, Displaced::default()),
        }
    }
    /// Atomically installs `(iss, g)`, returning any superseded grant in `Displaced`.
    ///
    /// RFC 7009 §2.1 same-grant-scope filtering is enforced centrally at `Slot::step`'s exit.
    pub(crate) fn rebase_grant(self, iss: Arc<Issuer>, g: Grant) -> (Self, Displaced) {
        let d = match self {
            Self::Granted(oi, og) => Displaced::from_grant(oi, og),
            _ => Displaced::default(),
        };
        (Self::Granted(iss, g), d)
    }
    /// Installs initial Stage 1/2 ONLY on `Unpinned | Pinned(_)` — refuses `Granted`.
    pub(crate) fn install_initial_stage12(self, iss: Arc<Issuer>) -> Result<Self, Self> {
        match self {
            Self::Unpinned | Self::Pinned(_) => Ok(Self::Registered(iss)),
            other => Err(other),
        }
    }
    pub(crate) fn to_stored(&self, binding_hash: [u8; 32]) -> StoredRecord {
        match self {
            Self::Granted(i, g) => StoredRecord::from_grant(binding_hash, i, g),
            _ => StoredRecord {
                binding_hash,
                endpoints: self.endpoints().cloned(),
                registration: self.registration().cloned(),
                grant: None,
            },
        }
    }
}

/// Zeroizing string wrapper used solely inside `StoredGrant` for disk serialization (`!Clone`).
pub(crate) struct ZeroStr(Zeroizing<String>);
impl ZeroStr {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for ZeroStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}
impl Serialize for ZeroStr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for ZeroStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(Zeroizing::new(String::deserialize(d)?)))
    }
}

/// Zeroizing 32-byte key wrapper (`!Clone`, redacted `Debug`, direct-into-`Zeroizing`
/// deserialization with zero unzeroized stack copies) preserving the legacy OBV1
/// `session_key` byte array verbatim on round-trip (`INFO-03`).
pub(crate) struct ZeroKey32(Zeroizing<[u8; 32]>);

impl ZeroKey32 {
    pub(crate) fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for ZeroKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for ZeroKey32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ZeroKey32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = ZeroKey32;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-byte array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut buf = Zeroizing::new([0u8; 32]);
                for (i, slot) in buf.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(33, &self));
                }
                Ok(ZeroKey32(buf))
            }
        }
        deserializer.deserialize_tuple(32, KeyVisitor)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredGrant {
    pub(crate) access_token: ZeroStr,
    #[serde(default)]
    pub(crate) refresh_token: Option<ZeroStr>,
    #[serde(default)]
    pub(crate) expires_at: Option<u64>,
    #[serde(default)]
    pub(crate) lifetime_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredRecord {
    pub(crate) binding_hash: [u8; 32],
    #[serde(default)]
    pub(crate) endpoints: Option<PinnedEndpoints>,
    #[serde(default)]
    pub(crate) registration: Option<RegisteredClient>,
    #[serde(default)]
    pub(crate) grant: Option<StoredGrant>,
}

impl StoredRecord {
    pub(crate) fn from_grant(binding_hash: [u8; 32], iss: &Issuer, g: &Grant) -> Self {
        let z = |s: &str| ZeroStr(Zeroizing::new(s.to_owned()));
        let w = ExposeWitness::for_vault;
        let sg = StoredGrant {
            access_token: z(g.access.expose(w())),
            refresh_token: g.refresh.as_ref().map(|r| z(r.expose(w()))),
            expires_at: g.expires_at,
            lifetime_secs: g.lifetime_secs,
        };
        Self {
            binding_hash,
            endpoints: Some(iss.endpoints.clone()),
            registration: iss.registration.clone(),
            grant: Some(sg),
        }
    }
    pub(crate) fn hydrate_chain(&self, exp_b: [u8; 32], now_m: Instant, now_u: UnixSecs) -> Chain {
        if self.binding_hash != exp_b {
            return Chain::Unpinned;
        }
        let Some(ep) = self.endpoints.clone() else {
            return Chain::Unpinned;
        };
        let Some(g) = &self.grant else {
            return match self.registration.clone() {
                Some(r) => {
                    let iss = Issuer {
                        endpoints: ep,
                        registration: Some(r),
                    };
                    Chain::Registered(Arc::new(iss))
                }
                None => Chain::Pinned(Box::new(ep)),
            };
        };
        let iss = Arc::new(Issuer {
            endpoints: ep,
            registration: self.registration.clone(),
        });
        let now_secs = now_u.as_u64();
        let rem = |e: u64| safe_mono_add(now_m, clamp_expiry_secs(e.saturating_sub(now_secs)));
        let acc = Secret::new(Zeroizing::new(g.access_token.as_str().to_owned()));
        let refr = g
            .refresh_token
            .as_ref()
            .map(|r| Secret::new(Zeroizing::new(r.as_str().into())));
        let grant = Grant {
            access: Arc::new(acc),
            expires_at: g.expires_at,
            expires_mono: g.expires_at.map(rem),
            lifetime_secs: g.lifetime_secs.map(clamp_expiry_secs),
            token_gen: 1,
            refresh: refr,
        };
        Chain::Granted(iss, grant)
    }
}

/// OBV1 on-disk vault JSON snapshot (`VAULT_VERSION = 2`).
///
/// Preserves the wire field names `session_key` (verbatim round-trip in `ZeroKey32`) and
/// `session_epoch` (exposed neutrally as `admin_epoch: u64`) for bidirectional OBV1 compatibility.
#[derive(Serialize, Deserialize)]
pub(crate) struct VaultSnapshot {
    pub(crate) version: u32,
    pub(crate) session_key: ZeroKey32,
    pub(crate) session_epoch: u64,
    #[serde(default)]
    pub(crate) records: BTreeMap<CredentialId, StoredRecord>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum VaultOpenError {
    #[error(transparent)]
    Sealed(#[from] SealedError),
    #[error("unsupported vault version {found} (expected {expected})")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error(transparent)]
    Rng(#[from] SecretError),
}

struct VaultInner {
    file: SealedFile<VaultSnapshot>,
    snap: VaultSnapshot,
    last_written: BTreeMap<CredentialId, (u64, u64)>,
}

/// `spawn_blocking`-backed wrapper over `SealedFile<VaultSnapshot>` preserving unknown records
/// and legacy OBV1 `session_key` bytes verbatim without ever copying key material onto the stack.
#[derive(Clone)]
pub(crate) struct VaultStore(Arc<Mutex<VaultInner>>);

pub(crate) type OpenedVault = (VaultStore, u64, BTreeMap<CredentialId, Chain>);

impl VaultStore {
    pub(crate) fn open(
        dir: PathBuf,
        key: &VaultKey,
        bindings: &BTreeMap<CredentialId, [u8; 32]>,
        now_m: Instant,
        now_u: UnixSecs,
    ) -> Result<OpenedVault, VaultOpenError> {
        let (mut file, loaded) = SealedFile::<VaultSnapshot>::open(dir, key)?;
        let snap = match loaded {
            Some(s) if s.version != VAULT_VERSION => {
                let err = VaultOpenError::UnsupportedVersion {
                    found: s.version,
                    expected: VAULT_VERSION,
                };
                return Err(err);
            }
            Some(s) => {
                for id in s.records.keys().filter(|id| !bindings.contains_key(*id)) {
                    tracing::warn!(credential = %id, "preserving unconfigured vault record");
                }
                s
            }
            None => {
                let s = VaultSnapshot {
                    version: VAULT_VERSION,
                    session_key: ZeroKey32::new(random_key_bytes::<32>()?),
                    session_epoch: 1,
                    records: BTreeMap::new(),
                };
                file.save(&s)?;
                s
            }
        };
        let admin_epoch = snap.session_epoch;
        let mut chains = BTreeMap::new();
        for (id, &b) in bindings {
            let c = snap
                .records
                .get(id)
                .map_or(Chain::Unpinned, |r| r.hydrate_chain(b, now_m, now_u));
            chains.insert(id.clone(), c);
        }
        let inner = VaultInner {
            file,
            snap,
            last_written: BTreeMap::new(),
        };
        Ok((Self(Arc::new(Mutex::new(inner))), admin_epoch, chains))
    }

    pub(crate) async fn save_record(
        &self,
        id: CredentialId,
        epoch: u64,
        txn: u64,
        rec: StoredRecord,
    ) -> Result<bool, SealedError> {
        let inner = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
            let fence = (epoch, txn);
            if g.last_written.get(&id).is_some_and(|&prev| fence <= prev) {
                return Ok(false);
            }
            let prev_fence = g.last_written.insert(id.clone(), fence);
            let prev_rec = g.snap.records.insert(id.clone(), rec);
            let res = {
                let VaultInner { file, snap, .. } = &mut *g;
                file.save(snap)
            };
            if let Err(err) = res {
                match prev_fence {
                    Some(pf) => {
                        g.last_written.insert(id.clone(), pf);
                    }
                    None => {
                        g.last_written.remove(&id);
                    }
                }
                match prev_rec {
                    Some(pr) => {
                        g.snap.records.insert(id, pr);
                    }
                    None => {
                        g.snap.records.remove(&id);
                    }
                }
                return Err(err);
            }
            Ok(true)
        })
        .await
        .map_err(|e| SealedError::Join(e.to_string()))?
    }

    pub(crate) async fn bump_and_save_admin_epoch(&self) -> Result<u64, SealedError> {
        let inner = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
            let prev_epoch = g.snap.session_epoch;
            let next_epoch = prev_epoch
                .checked_add(1)
                .ok_or_else(|| SealedError::Json("admin_epoch overflow".into()))?;
            g.snap.session_epoch = next_epoch;
            let res = {
                let VaultInner { file, snap, .. } = &mut *g;
                file.save(snap)
            };
            if let Err(err) = res {
                g.snap.session_epoch = prev_epoch;
                return Err(err);
            }
            Ok(next_epoch)
        })
        .await
        .map_err(|e| SealedError::Join(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::secret::parse_vault_key;

    fn ep(s: &str) -> PinnedEndpoints {
        PinnedEndpoints {
            issuer: Some(format!("https://idp{s}.example.com")),
            authorization_endpoint: OutboundUrl::parse(&format!(
                "https://idp{s}.example.com/authorize"
            ))
            .unwrap(),
            token_endpoint: OutboundUrl::parse(&format!("https://idp{s}.example.com/token"))
                .unwrap(),
            revocation_endpoint: Some(
                OutboundUrl::parse(&format!("https://idp{s}.example.com/revoke")).unwrap(),
            ),
            registration_endpoint: None,
            iss_param_supported: true,
        }
    }

    fn grant(a: &str, r: Option<&str>) -> Grant {
        Grant {
            access: Arc::new(Secret::new(Zeroizing::new(a.into()))),
            expires_at: Some(2_000_000_000),
            expires_mono: Some(Instant::now()),
            lifetime_secs: Some(3600),
            token_gen: 1,
            refresh: r.map(|s| Secret::new(Zeroizing::new(s.into()))),
        }
    }

    #[test]
    fn telescope_laws_refuse_chimera_and_conserve_displaced_tokens() {
        let i1 = Arc::new(Issuer {
            endpoints: ep("1"),
            registration: Some(RegisteredClient {
                client_id: "cid-1".into(),
                redirect_uri: "https://b.example/cb".into(),
            }),
        });
        let i2 = Arc::new(Issuer {
            endpoints: ep("2"),
            registration: None,
        });
        let c = Chain::Unpinned
            .install_initial_stage12(Arc::clone(&i1))
            .unwrap();
        let (c, d0) = c.rebase_grant(Arc::clone(&i1), grant("a1", Some("r1")));
        assert!(d0.0.is_empty());
        let (c, d_same) = c.rebase_grant(Arc::clone(&i1), grant("a1b", Some("r1b")));
        assert_eq!(d_same.0.len(), 2);
        let c = c.install_initial_stage12(Arc::clone(&i2)).unwrap_err();
        assert_eq!(c.endpoints().unwrap(), &i1.endpoints);
        let (c, d1) = c.rebase_grant(Arc::clone(&i2), grant("a2", Some("r2")));
        assert_eq!(d1.0.len(), 2);
        let (c, d2) = c.clear_grant();
        assert_eq!(d2.0.len(), 2);
        assert!(c.grant().is_none() && c.endpoints().unwrap() == &i2.endpoints);
    }

    #[test]
    fn zero_key_32_redacts_debug_and_round_trips_obv1_json_array() {
        let raw = [0x33u8; 32];
        let z = ZeroKey32::new(Zeroizing::new(raw));
        assert_eq!(format!("{z:?}"), "[redacted]");
        let json = serde_json::to_string(&z).unwrap();
        let expected = serde_json::to_string(&raw).unwrap();
        assert_eq!(json, expected);
        let back: ZeroKey32 = serde_json::from_str(&json).unwrap();
        assert_eq!(*back.0, raw);
        assert!(serde_json::from_str::<ZeroKey32>("[1,2,3]").is_err());
    }

    #[tokio::test]
    async fn vault_fails_closed_on_wrong_version_and_preserves_unknown_records() {
        let tmp = tempdir().unwrap();
        let key = parse_vault_key(&[0x77u8; 32]).unwrap();
        let kept = CredentialId::parse("kept").unwrap();
        let other = CredentialId::parse("unknown_old").unwrap();
        let dir1 = tmp.path().join("v2");
        let both = BTreeMap::from([(kept.clone(), [1u8; 32]), (other.clone(), [2u8; 32])]);
        let now_u = UnixSecs::new(100);
        let (store, _, _) =
            VaultStore::open(dir1.clone(), &key, &both, Instant::now(), now_u).unwrap();
        let iss = Arc::new(Issuer {
            endpoints: ep("1"),
            registration: None,
        });
        assert!(
            store
                .save_record(
                    other.clone(),
                    1,
                    1,
                    Chain::Granted(iss, grant("t", Some("r"))).to_stored([2u8; 32]),
                )
                .await
                .unwrap()
        );
        drop(store);

        let only = BTreeMap::from([(kept.clone(), [1u8; 32])]);
        let (s2, _, _) =
            VaultStore::open(dir1.clone(), &key, &only, Instant::now(), now_u).unwrap();
        assert!(
            s2.save_record(
                kept.clone(),
                1,
                1,
                Chain::Pinned(Box::new(ep("2"))).to_stored([1u8; 32]),
            )
            .await
            .unwrap()
        );
        drop(s2);

        let (_, _, chains) = VaultStore::open(dir1, &key, &both, Instant::now(), now_u).unwrap();
        assert!(chains.get(&other).unwrap().grant().is_some());

        let dir_bad = tmp.path().join("v99");
        let (mut raw, _) = SealedFile::<VaultSnapshot>::open(dir_bad.clone(), &key).unwrap();
        raw.save(&VaultSnapshot {
            version: 99,
            session_key: ZeroKey32::new(Zeroizing::new([0u8; 32])),
            session_epoch: 1,
            records: BTreeMap::new(),
        })
        .unwrap();
        drop(raw);
        assert!(matches!(
            VaultStore::open(dir_bad, &key, &only, Instant::now(), now_u).err(),
            Some(VaultOpenError::UnsupportedVersion {
                found: 99,
                expected: VAULT_VERSION
            })
        ));
    }

    #[tokio::test]
    async fn vault_epoch_fences_older_writes_and_rolls_back_on_save_error() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let key = parse_vault_key(&[0x88u8; 32]).unwrap();
        let a = CredentialId::parse("cred_a").unwrap();
        let b = CredentialId::parse("cred_b").unwrap();
        let dir = tmp.path().join("vault");
        let bindings = BTreeMap::from([(a.clone(), [1u8; 32]), (b.clone(), [2u8; 32])]);
        let now_u = UnixSecs::new(100);
        let (store, _, _) =
            VaultStore::open(dir.clone(), &key, &bindings, Instant::now(), now_u).unwrap();
        let iss1 = Arc::new(Issuer {
            endpoints: ep("1"),
            registration: None,
        });

        assert!(
            store
                .save_record(
                    b.clone(),
                    1,
                    1,
                    Chain::Granted(Arc::clone(&iss1), grant("b-live", Some("r-live")))
                        .to_stored([2u8; 32]),
                )
                .await
                .unwrap()
        );
        assert!(
            !store
                .save_record(
                    b.clone(),
                    0,
                    2,
                    Chain::Granted(Arc::clone(&iss1), grant("b-stale", Some("r-stale")))
                        .to_stored([2u8; 32]),
                )
                .await
                .unwrap()
        );
        assert!(
            !store
                .save_record(
                    b.clone(),
                    1,
                    1,
                    Chain::Granted(Arc::clone(&iss1), grant("b-dup", None)).to_stored([2u8; 32]),
                )
                .await
                .unwrap()
        );

        let decoy = tmp.path().join("decoy");
        fs::write(&decoy, b"x").unwrap();
        let tmp_file = dir.join("state.sealed.tmp");
        symlink(&decoy, &tmp_file).unwrap();

        assert!(
            store
                .save_record(
                    a.clone(),
                    1,
                    1,
                    Chain::Granted(Arc::clone(&iss1), grant("a-rejected", Some("r-rej")))
                        .to_stored([1u8; 32]),
                )
                .await
                .is_err()
        );
        assert!(store.bump_and_save_admin_epoch().await.is_err());
        {
            let g = store.0.lock().unwrap();
            assert!(!g.last_written.contains_key(&a));
            assert!(!g.snap.records.contains_key(&a));
            assert_eq!(g.snap.session_epoch, 1);
        }

        fs::remove_file(&tmp_file).unwrap();
        assert!(
            store
                .save_record(
                    b.clone(),
                    1,
                    2,
                    Chain::Granted(Arc::clone(&iss1), grant("b-v2", Some("r-v2")))
                        .to_stored([2u8; 32]),
                )
                .await
                .unwrap()
        );
        drop(store);

        let (store2, admin_epoch, chains) =
            VaultStore::open(dir.clone(), &key, &bindings, Instant::now(), now_u).unwrap();
        assert_eq!(
            admin_epoch, 1,
            "failed bump_and_save_admin_epoch must roll back"
        );
        assert_eq!(store2.bump_and_save_admin_epoch().await.unwrap(), 2);
        assert!(
            chains.get(&a).unwrap().grant().is_none(),
            "failed save_record must not leak into subsequent saves"
        );
        assert_eq!(
            chains
                .get(&b)
                .unwrap()
                .grant()
                .unwrap()
                .access
                .expose(ExposeWitness::for_wire()),
            "b-v2"
        );
        assert!(
            store2
                .save_record(
                    a.clone(),
                    1,
                    1,
                    Chain::Granted(iss1, grant("a-ok", None)).to_stored([1u8; 32]),
                )
                .await
                .unwrap()
        );
        drop(store2);
        let (_, admin_epoch2, _) =
            VaultStore::open(dir, &key, &bindings, Instant::now(), now_u).unwrap();
        assert_eq!(admin_epoch2, 2);
    }

    #[test]
    fn hydrate_clamps_huge_expires_at_without_panicking() {
        let iss = Arc::new(Issuer {
            endpoints: ep("1"),
            registration: None,
        });
        let mut rec = Chain::Granted(iss, grant("a", None)).to_stored([9u8; 32]);
        let g = rec.grant.as_mut().unwrap();
        (g.expires_at, g.lifetime_secs) = (Some(u64::MAX), Some(u64::MAX));
        let c = rec.hydrate_chain([9u8; 32], Instant::now(), UnixSecs::new(1_750_000_000));
        assert!(c.grant().unwrap().expires_mono.is_some());
    }
}
