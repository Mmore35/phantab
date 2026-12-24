//! Google's signature over a Chrome Web Store package (`_metadata/verified_contents.json`), the one
//! Chrome's own content verifier checks. It names the extension, its version and a hash of each file as
//! uploaded (SR-19).
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::signature::Verifier as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// Chromium's `kWebstoreSignaturesPublicKey` (`extensions/common/constants.cc`). When Google changes it,
/// newer packages are refused until a phantab knows the new one.
const GOOGLE_KEY: &str = include_str!("../../../onboarding/webstore-signing-key.txt");
/// Chromium's `verified_contents.cc` and `content_hash_tree.cc` fix these too.
const BLOCK: usize = 4096;
const BRANCHES: usize = BLOCK / 32;

/// Each file's [`tree_hash`] in the package Google signed as `version` of the extension `id`, by
/// `/`-separated path. `None` unless `contents` holds Google's own signature over exactly that.
pub(crate) fn signed_files(contents: &[u8], id: &str, version: &str) -> Option<BTreeMap<String, String>> {
    let contents: Value = serde_json::from_slice(contents).ok()?;
    let signed =
        &contents.as_array()?.iter().find(|c| c["description"] == "treehash per file")?["signed_content"];
    let payload = signed["payload"].as_str()?;
    // The publisher signs too, with a key of its own; only the Store's counts.
    let google = signed["signatures"].as_array()?.iter().find(|s| s["header"]["kid"] == "webstore")?;
    let message = format!("{}.{payload}", google["protected"].as_str()?);
    let signature =
        Signature::try_from(URL_SAFE_NO_PAD.decode(google["signature"].as_str()?).ok()?.as_slice());
    let key = rsa::PublicKey::from_public_key_pem(GOOGLE_KEY).ok()?;
    VerifyingKey::<Sha256>::new(key).verify(message.as_bytes(), &signature.ok()?).ok()?;

    // Nothing of the payload is read before this line.
    let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    if payload["item_id"] != id || payload["item_version"] != version {
        return None;
    }
    let hashes = payload["content_hashes"].as_array()?.iter().find(|h| h["format"] == "treehash")?;
    if hashes["block_size"] != BLOCK || hashes["hash_block_size"] != BLOCK {
        return None;
    }
    hashes["files"]
        .as_array()?
        .iter()
        .map(|f| Some((f["path"].as_str()?.to_owned(), f["root_hash"].as_str()?.to_owned())))
        .collect()
}

/// The hash Google signs for a file: SHA-256 of each 4 KiB block, then of each 128 hashes, up to one.
pub(crate) fn tree_hash(bytes: &[u8]) -> String {
    let hash = |part: &[u8]| Sha256::digest(part).to_vec();
    let mut level: Vec<Vec<u8>> =
        if bytes.is_empty() { vec![hash(&[])] } else { bytes.chunks(BLOCK).map(hash).collect() };
    while level.len() > 1 {
        level = level.chunks(BRANCHES).map(|node| hash(&node.concat())).collect();
    }
    URL_SAFE_NO_PAD.encode(level.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &[u8] = include_bytes!("../tests/fixtures/store-0.6.11/_metadata/verified_contents.json");

    #[test]
    fn only_googles_own_signature_over_this_id_and_version_counts() {
        let id = crate::store::id(true);
        let files = signed_files(REAL, id, "0.6.11").unwrap();
        assert_eq!(files.len(), 17);
        let worker = include_bytes!("../tests/fixtures/store-0.6.11/background.js");
        assert_eq!(files["background.js"], tree_hash(worker), "more than one block");
        assert!(signed_files(REAL, id, "0.6.12").is_none(), "another version");
        assert!(signed_files(REAL, crate::store::id(false), "0.6.11").is_none(), "another extension");

        let real: Value = serde_json::from_slice(REAL).unwrap();
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut contents = real.clone();
            change(&mut contents[0]["signed_content"]);
            contents.to_string().into_bytes()
        };
        assert!(signed_files(&changed(&|_| ()), id, "0.6.11").is_some());
        let payload = real[0]["signed_content"]["payload"].as_str().unwrap();
        let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        let forged = URL_SAFE_NO_PAD.encode(payload.replace("0.6.11", "0.6.12"));
        let forged = changed(&|c| c["payload"] = forged.clone().into());
        assert!(signed_files(&forged, id, "0.6.12").is_none(), "a payload Google did not sign");
        // The publisher's signature is real too, but anyone can publish.
        let publisher = changed(&|c| {
            let theirs =
                c["signatures"].as_array().unwrap().iter().find(|s| s["header"]["kid"] == "publisher");
            let mut theirs = theirs.unwrap().clone();
            theirs["header"]["kid"] = "webstore".into();
            c["signatures"] = Value::Array(vec![theirs]);
        });
        assert!(signed_files(&publisher, id, "0.6.11").is_none(), "signed by someone else");
        assert!(signed_files(&changed(&|c| c["signatures"] = Value::Array(vec![])), id, "0.6.11").is_none());
        for junk in [&b""[..], b"[]", b"{}", b"[{\"description\":\"treehash per file\"}]"] {
            assert!(signed_files(junk, id, "0.6.11").is_none());
        }
    }

    #[test]
    fn the_tree_hash_covers_every_block() {
        // One level, two levels, and past the 128 hashes of one node.
        for len in [0, 1, BLOCK, BLOCK + 1, BLOCK * BRANCHES + 1] {
            let bytes = vec![7u8; len];
            let mut other = bytes.clone();
            if let Some(last) = other.last_mut() {
                *last = 8;
                assert_ne!(tree_hash(&bytes), tree_hash(&other), "{len}");
            }
            assert_eq!(tree_hash(&bytes).len(), 43);
        }
    }
}
