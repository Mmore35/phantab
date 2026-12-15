//! `browser_save_authenticator` against a real Chrome (headless, its own profile) on the testkit's
//! `setup/qr` page: the codes are pictured by Chrome, read by the real `read-qr` child, and handed to a
//! source held in memory, never a real vault. Skips without `PHANTAB_TEST_CHROME`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod signin_support;

use phantab::signin::{MemorySource, save_authenticator_with_source_for_test};
use phantab_testkit::qr::SETUP_KEY;
use phantab_testkit::sign_in::CODE;
use phantab_testkit::skip_unless_chrome;
use serde_json::{Value, json};
use signin_support::{Fixture, Lane, Rec};

struct Cx {
    lane: Lane,
    fx: Fixture,
}

impl Cx {
    async fn open(&self, query: &str) -> std::sync::Arc<Rec> {
        self.lane.open("a", &format!("{}/setup/qr?{query}", self.fx.server.origin())).await
    }

    async fn save(&self, r: &Rec, src: &MemorySource) -> Value {
        let args = json!({"pageId": r.id});
        let save = save_authenticator_with_source_for_test(&self.lane, "a", &args, src);
        let phantab = env!("CARGO_BIN_EXE_phantab").into();
        phantab::qr::PROGRAM_FOR_TEST.scope(phantab, save).await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_setup_page_s_key_is_read_from_what_chrome_draws() {
    let Some(chrome) = skip_unless_chrome() else { return };
    let fx = Fixture::new();
    fx.reset();
    let profile = tempfile::Builder::new().prefix("phantab-setup-profile-").tempdir().unwrap();
    let lane = Lane::launch(&chrome, profile.path(), fx.provider(), fx.guard()).await;
    let cx = Cx { lane, fx };

    for query in ["show=one", "show=one&dark", "show=one&below", "show=one,web", "link", "show=one&link"] {
        let src = MemorySource::default();
        let r = cx.open(query).await;
        assert_eq!(cx.save(&r, &src).await, json!({"status": "saved"}), "{query}");
        assert!(src.key_matches(SETUP_KEY), "{query}: another key was saved");
        cx.lane.close(&r).await;
    }
    let not = |why: &str| json!({"status": "not-a-setup", "reason": why});
    // A key written out as text says nothing about what it is for.
    for (query, answer) in [("show=one,other", not("several-keys")), ("show=web&text", not("no-key"))] {
        let src = MemorySource::default();
        let r = cx.open(query).await;
        assert_eq!(cx.save(&r, &src).await, answer, "{query}");
        assert_eq!(src.keys(), 0, "{query}");
        cx.lane.close(&r).await;
    }

    // A code the page had not drawn yet is read by the next call.
    let src = MemorySource::default();
    let r = cx.open("show=one&late").await;
    let mut answer = cx.save(&r, &src).await;
    if answer != json!({"status": "saved"}) {
        assert_eq!(answer, not("no-key"));
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        answer = cx.save(&r, &src).await;
    }
    assert_eq!(answer, json!({"status": "saved"}));

    // The rest of the setup: a sign-in on the same page fills the code the saved key now makes.
    let signed = cx.lane.sign("a", &r.id, &json!({})).await.unwrap();
    let posts = cx.fx.server.requests();
    let posted = posts.iter().any(|p| p.method == "POST" && p.form("app_otp").as_deref() == Some(CODE));
    assert!(posted, "the code was not sent: {signed}");
    cx.lane.close_all().await;
}
