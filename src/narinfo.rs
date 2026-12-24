//! The record ("narinfo") that cache.nixos.org keeps for every store path: its hash, size,
//! references and a signature over all of that.
//!
//! Everything rests on one check, [`NarInfo::check`]. A record only becomes [`Signed`] if a key we
//! trust signed it, and the rest of the program only works with [`Signed`] ones. So it does not
//! matter who handed the record over: the main cache, our own database or a peer.
//!
//! Which keys those are is up to [`Trust`]: the main cache's, and in unsafe mode the swarm's own.

use std::{
    fmt::{self, Display, Write},
    ops::Deref,
};

use anyhow::{Context, Result, anyhow, ensure};
use data_encoding::{BASE64, HEXLOWER};

use crate::nix32;

/// A key we trust, written like in nix.conf: `cache.nixos.org-1:6NCH...`
#[derive(Clone, Debug)]
pub struct TrustedKey {
    name: String,
    key: iroh::PublicKey,
    /// The main cache's, not the swarm's.
    official: bool,
}

impl TrustedKey {
    pub fn parse(text: &str) -> Result<Self> {
        let (name, key) = text.trim().split_once(':').context("a public key looks like `name:base64`")?;
        let key = BASE64.decode(key.as_bytes()).context("a public key looks like `name:base64`")?;
        let key = key.as_slice().try_into().context("a public key has 32 bytes")?;
        let key = iroh::PublicKey::from_bytes(key).map_err(|e| anyhow!("{e}"))?;
        Ok(Self { name: name.into(), key, official: true })
    }
}

impl Display for TrustedKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}:{}", self.name, BASE64.encode(self.key.as_bytes()))
    }
}

/// Signs records like a binary cache does.
#[derive(Clone)]
pub struct Signer {
    name: String,
    key: iroh::SecretKey,
}

impl Signer {
    pub fn new(name: &str, key: iroh::SecretKey) -> Self {
        Self { name: name.into(), key }
    }

    pub fn public(&self) -> TrustedKey {
        TrustedKey { name: self.name.clone(), key: self.key.public(), official: false }
    }

    pub fn sign(&self, mut info: NarInfo) -> NarInfo {
        let signature = self.key.sign(info.fingerprint().as_bytes());
        info.sigs.push(format!("{}:{}", self.name, BASE64.encode(&signature.to_bytes())));
        info
    }
}

/// Whose signatures count.
pub struct Trust {
    pub cache: TrustedKey,
    /// Only in unsafe mode. Every member of the swarm has this key, it is made from the phrase.
    pub swarm: Option<Signer>,
}

impl Trust {
    /// `everything`: this is between two machines that are both in unsafe mode, so what the main
    /// cache does not know may carry the swarm's signature instead.
    pub fn check(&self, info: NarInfo, store_hash: &str, everything: bool) -> Result<Signed> {
        let official = info.clone().check(store_hash, &self.cache);
        match &self.swarm {
            Some(swarm) if everything && official.is_err() => info.check(store_hash, &swarm.public()),
            _ => official,
        }
    }
}

/// A record as somebody sent it. Nothing in here can be trusted yet.
#[derive(Clone, Debug, PartialEq)]
pub struct NarInfo {
    /// `/nix/store/<hash>-<name>`
    pub path: String,
    pub nar_hash: [u8; 32],
    pub nar_size: u64,
    /// `<hash>-<name>` of every path this one needs, sorted
    pub refs: Vec<String>,
    /// `<key name>:<base64>`
    pub sigs: Vec<String>,
    pub deriver: Option<String>,
    /// Where the main cache keeps the content, and how it is packed. Only known if the record came
    /// from there.
    pub file: Option<(String, String)>,
}

impl NarInfo {
    pub fn parse(text: &str) -> Result<Self> {
        let mut sigs = vec![];
        let (mut path, mut hash, mut size, mut refs, mut deriver) = (None, None, None, None, None);
        let (mut url, mut compression) = (None, None);
        for line in text.lines() {
            let Some((key, value)) = line.split_once(':') else { continue };
            let value = value.trim();
            match key {
                "StorePath" => path = Some(value),
                "NarHash" => hash = Some(value),
                "NarSize" => size = Some(value),
                "References" => refs = Some(value),
                "Deriver" => deriver = Some(value),
                "URL" => url = Some(value.to_owned()),
                "Compression" => compression = Some(value.to_owned()),
                "Sig" => sigs.push(value.to_owned()),
                _ => {}
            }
        }
        Ok(Self {
            path: path.context("no StorePath")?.into(),
            nar_hash: parse_sha256(hash.context("no NarHash")?).context("bad NarHash")?,
            nar_size: size.context("no NarSize")?.parse().context("bad NarSize")?,
            // the main cache leaves the line out if there are none. leaving out more is no use,
            // the signature covers them
            refs: refs.unwrap_or_default().split_whitespace().map(Into::into).collect(),
            sigs,
            deriver: deriver.filter(|d| is_store_name(d)).map(Into::into),
            file: url.zip(compression),
        })
    }

    /// What the signature covers. Same text as nix's `ValidPathInfo::fingerprint`.
    fn fingerprint(&self) -> String {
        let dir = self.path.rsplit_once('/').map_or("", |(dir, _)| dir);
        let refs: Vec<_> = self.refs.iter().map(|r| format!("{dir}/{r}")).collect();
        let hash = nix32::encode(&self.nar_hash);
        format!("1;{};sha256:{hash};{};{}", self.path, self.nar_size, refs.join(","))
    }

    /// The one check: is this the record of `store_hash`, signed with this key?
    pub fn check(mut self, store_hash: &str, key: &TrustedKey) -> Result<Signed> {
        let name = self.path.rsplit_once('/').map_or("", |(_, name)| name);
        ensure!(is_store_name(name) && name.starts_with(store_hash), "this record is for {}", self.path);
        // names are joined with "," in the fingerprint, so a name must not contain one itself
        ensure!(self.refs.iter().all(|r| is_store_name(r)), "strange reference");
        ensure!(self.nar_size > 0, "unknown size");

        let text = self.fingerprint();
        // the others may be anything, so they are not passed on
        self.sigs.retain(|sig| {
            sig.split_once(':')
                .filter(|(name, _)| *name == key.name)
                .and_then(|(_, sig)| BASE64.decode(sig.as_bytes()).ok())
                .and_then(|sig| iroh::Signature::try_from(sig.as_slice()).ok())
                .is_some_and(|sig| key.key.verify(text.as_bytes(), &sig).is_ok())
        });
        self.sigs.truncate(1);
        ensure!(!self.sigs.is_empty(), "no valid signature from {}", key.name);
        Ok(Signed { info: self, official: key.official })
    }
}

/// A record with a signature that is really good. [`NarInfo::check`] is the only way to get one.
#[derive(Clone, Debug)]
pub struct Signed {
    info: NarInfo,
    /// Signed by the main cache, so that has the path too.
    pub official: bool,
}

impl Deref for Signed {
    type Target = NarInfo;
    fn deref(&self) -> &NarInfo {
        &self.info
    }
}

impl Signed {
    pub fn name(&self) -> &str {
        self.path.rsplit_once('/').map_or("", |(_, name)| name)
    }

    pub fn store_hash(&self) -> &str {
        &self.name()[..32]
    }

    /// As text, pointing at our own download address. Nix gets this, and so do peers.
    ///
    /// The address says which content it is: nix may remember it for weeks, and by then a path
    /// that is not official may have been built again, with another result.
    pub fn render(&self) -> String {
        let hash = nix32::encode(&self.nar_hash);
        let mut text = format!(
            "StorePath: {path}\nURL: nar/{store_hash}-{hash}.nar\nCompression: none\nFileHash: sha256:{hash}\nFileSize: {size}\nNarHash: sha256:{hash}\nNarSize: {size}\nReferences: {refs}\n",
            path = self.path,
            store_hash = self.store_hash(),
            size = self.nar_size,
            refs = self.refs.join(" "),
        );
        if let Some(deriver) = &self.deriver {
            let _ = writeln!(text, "Deriver: {deriver}");
        }
        for sig in &self.sigs {
            let _ = writeln!(text, "Sig: {sig}");
        }
        text
    }
}

/// `sha256:` followed by hex (nix's database) or nix32 (narinfo files).
pub fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let digest = text.strip_prefix("sha256:")?;
    match digest.len() {
        64 => HEXLOWER.decode(digest.as_bytes()).ok()?.try_into().ok(),
        _ => nix32::decode(digest),
    }
}

/// `<hash>-<name>` with nothing in it that nix would not allow.
fn is_store_name(text: &str) -> bool {
    text.is_ascii()
        && text.len() > 33
        && nix32::is_store_hash(&text[..32])
        && text.as_bytes()[32] == b'-'
        && text[33..].bytes().all(|c| c.is_ascii_alphanumeric() || b"+-._?=".contains(&c))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

    /// From https://cache.nixos.org/<hash>.narinfo, like the next one.
    const REAL: &str = include_str!("testdata/real.narinfo");

    fn key() -> TrustedKey {
        TrustedKey::parse(KEY).unwrap()
    }

    /// This one needs no other path, so it has no line for that.
    const ALONE: &str = include_str!("testdata/alone.narinfo");

    fn hash(info: &NarInfo) -> String {
        info.path["/nix/store/".len()..][..32].into()
    }

    #[test]
    fn accepts_a_real_record() {
        for text in [REAL, ALONE] {
            let info = NarInfo::parse(text).unwrap();
            let signed = info.clone().check(&hash(&info), &key()).unwrap();
            // what we hand to nix still carries everything the signature covers
            let again = NarInfo::parse(&signed.render()).unwrap();
            assert_eq!(NarInfo { file: info.file.clone(), ..again.clone() }, info);
            again.check(&hash(&info), &key()).unwrap();

            let mut stuffed = info.clone();
            stuffed.sigs = vec!["mallory-1:AAAA".into(), info.sigs[0].clone(), info.sigs[0].clone(), "x".into()];
            assert_eq!(stuffed.check(&hash(&info), &key()).unwrap().sigs, info.sigs);
        }
    }

    #[test]
    fn refuses_any_change() {
        let info = NarInfo::parse(REAL).unwrap();
        let hash = hash(&info);
        let refused = |change: &dyn Fn(&mut NarInfo)| {
            let mut info = info.clone();
            change(&mut info);
            info.check(&hash, &key()).is_err()
        };
        assert!(!refused(&|_| ()), "the untouched record is fine");
        assert!(refused(&|i| i.nar_hash[0] ^= 1), "other content");
        assert!(refused(&|i| i.nar_size += 1), "other size");
        assert!(refused(&|i| i.path.push('x')), "other name");
        assert!(refused(&|i| drop(i.refs.pop())), "missing reference");
        assert!(refused(&|i| i.refs = vec![i.refs.join(",/nix/store/")]), "two references glued into one");
        assert!(refused(&|i| i.sigs.clear()), "no signature");
        assert!(refused(&|i| i.sigs = vec![i.sigs[0].replace("cache.nixos.org-1", "mallory-1")]), "other key name");
    }

    #[test]
    fn refuses_the_record_of_another_path() {
        let info = NarInfo::parse(REAL).unwrap();
        assert!(info.check(&"0".repeat(32), &key()).is_err());
    }
}
