//! `browser_sign_in` against a real Chrome and the fake provider: every documented
//! sign-in case, on the testkit `sign-in/*` fixtures. Skips without `PHANTAB_TEST_CHROME`.
//!
//! One test, one Chrome, cases in a fixed order: the last case checks every status was reached and
//! no form of the fixture password is in a result, an error or the runtime folder.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

mod signin_support;

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use futures_util::FutureExt as _;
use phantab::sign_in_guard::{clear_guard, iso, now_millis};
use phantab::signin::{Phase, SignInRecord as _, check_call};
use phantab_testkit::sign_in::{
    CODE, PASSKEY_ID, PASSKEY_KEY, PASSKEY_USER, PASSWORD, USERNAME, find_leak, fixture_leak_forms,
    passkey_leak_forms,
};
use phantab_testkit::{RecordedRequest, skip_unless_chrome};
use serde_json::{Value, json};
use signin_support::{ALL_STATUSES, Fixture, Lane, Rec, Seen};

struct Cx {
    lane: Lane,
    fx: Fixture,
    seen: Seen,
}

impl Cx {
    async fn open(&self, page: &str) -> Arc<Rec> {
        self.lane.open("a", &self.fx.url(page)).await
    }

    async fn open_watched(&self, page: &str) -> Arc<Rec> {
        self.lane.open_watched("a", &self.fx.url(page)).await
    }

    /// Signs: no value in the result, and none left in a field unless the page is held.
    async fn sign_on(&self, lane: &Lane, r: &Rec, args: Value) -> Value {
        let result = lane.sign("a", &r.id, &args).await.unwrap();
        self.seen.note(&result);
        let forms = [fixture_leak_forms(), passkey_leak_forms()].concat();
        assert!(find_leak(&result.to_string(), &forms).is_none(), "a value is in the result");
        if self.lane.has(&r.id) && r.phase() != Some(Phase::Unblanked) {
            let left = r.input_values().await;
            let status = &result["status"];
            assert!(!left.iter().any(|v| v == PASSWORD), "{status} left the password in a field");
            assert!(!left.iter().any(|v| v == CODE), "{status} left the code in a field");
        }
        result
    }

    async fn sign(&self, r: &Rec) -> Value {
        self.sign_on(&self.lane, r, json!({})).await
    }

    /// After a site showed a value back: the call went on and said so, the page is
    /// still the agent's, and the echoes handed to the host leave no form of a value in the page's URL,
    /// title or markup, which do show one. A failure names the form's index, never the form.
    async fn echoed(&self, r: &Rec, result: &Value) {
        assert_ne!(result["status"], json!("leak-stopped"), "{result}");
        assert_eq!(result["echoed"], json!(true), "{result}");
        assert!(result["note"].as_str().is_some_and(|n| n.contains("redacts")), "{result}");
        assert!(self.lane.has(&r.id), "the page stays the agent's");
        let shown = r
            .eval_main("()=>[location.href,document.title,document.documentElement.outerHTML].join(' ')")
            .await;
        let shown = shown.as_str().unwrap().to_owned();
        let forms = fixture_leak_forms();
        assert!(find_leak(&shown, &forms).is_some(), "the fixture shows a value");
        let echoes = self.lane.echoes.lock().unwrap().clone();
        assert!(!echoes.is_empty(), "the host was handed an echo");
        let mut redacted = shown;
        for echo in &echoes {
            if let Some(out) = echo.redact(&redacted) {
                redacted = out;
            }
        }
        let left = forms.iter().position(|f| redacted.contains(f.as_str()));
        assert_eq!(left, None, "form {left:?} of the value is left after the redaction");
        assert!(redacted.contains("[redacted]"));
    }

    async fn once(&self, page: &str) -> Value {
        self.fx.reset();
        let r = self.open(page).await;
        let out = self.sign(&r).await;
        if self.lane.has(&r.id) {
            self.lane.close(&r).await;
        }
        out
    }

    fn posts(&self) -> Vec<RecordedRequest> {
        self.fx.server.posts()
    }

    fn post_field(&self, i: usize, name: &str) -> Option<String> {
        self.posts().get(i).and_then(|p| p.form(name))
    }

    /// Whether POST `i` carried `value` in `name`. A bool, so a failure does not print the value.
    fn posted(&self, i: usize, name: &str, value: &str) -> bool {
        self.post_field(i, name).as_deref() == Some(value)
    }

    fn requests(&self) -> Vec<Value> {
        self.fx.requests()
    }

    fn url_any(&self, i: usize, pred: &dyn Fn(&str) -> bool) -> bool {
        self.requests()[i]["urls"].as_array().unwrap().iter().any(|u| pred(u.as_str().unwrap()))
    }

    fn control(&self, fields: &Value) {
        self.fx.control(fields);
    }

    /// Signs while `during` runs when the page reaches `/hook/detach-me`.
    async fn sign_with_hook<F, Fut>(&self, r: &Rec, during: F) -> Value
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        let gate = self.fx.server.gate("detach-me");
        let hook = async {
            if gate.arrived(Duration::from_secs(20)).await {
                during().await;
            }
            gate.release();
        };
        let (result, ()) = tokio::join!(self.sign(r), hook);
        drop(gate);
        result
    }
}

/// The address an opted-in call types (SR-97): not a saved value, so no leak form looks for it.
const ADDRESS: &str = "owner@example.test";

fn status(s: &str) -> Value {
    json!({"status": s})
}

fn status_reason(s: &str, r: &str) -> Value {
    json!({"status": s, "reason": r})
}

/// A passkey wall, with the fixed word for why the saved passkey was not used.
fn passkey_wall(why: &str) -> Value {
    json!({"status": "wall", "reason": "passkey", "passkey": why})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_sign_in_against_a_real_chrome_and_a_fake_provider() {
    let Some(chrome) = skip_unless_chrome() else { return };
    let fx = Fixture::new();
    let profile = tempfile::Builder::new().prefix("phantab-sign-in-profile-").tempdir().unwrap();
    let lane = Lane::launch(&chrome, profile.path(), fx.provider(), fx.guard()).await;
    let cx = Cx { lane, fx, seen: Seen::default() };
    cx.fx.control(&json!({}));
    let mut failed: Vec<String> = Vec::new();
    let only = std::env::var("PHANTAB_SIGNIN_CASE").ok();

    macro_rules! case {
        ($name:expr, $body:expr) => {{
            let name: String = $name.to_string();
            if only.as_deref().is_none_or(|o| name.contains(o)) {
                let began = Instant::now();
                // Boxed: 67 case futures inline in one test future overflow the test thread's stack, which
                // aborts the process and leaves this Chrome running, holding the output pipe open.
                let outcome = AssertUnwindSafe(Box::pin($body)).catch_unwind().await;
                eprintln!(
                    "case {} ({} ms): {}",
                    name,
                    began.elapsed().as_millis(),
                    if outcome.is_ok() { "ok" } else { "FAILED" }
                );
                if outcome.is_err() {
                    failed.push(name);
                    cx.lane.close_all().await;
                }
            }
        }};
    }

    case!("one-page form: both values sent once, in one POST", async {
        assert_eq!(cx.once("one").await, status("submitted"));
        assert_eq!(cx.posts().len(), 1);
        assert_eq!(cx.post_field(0, "user").as_deref(), Some(USERNAME));
        assert!(cx.posted(0, "pass", PASSWORD), "the password was not posted");
        let q = &cx.requests()[0];
        assert_eq!(q["want"], json!(["username", "password"]));
        assert_eq!(q["accountKey"], Value::Null);
        assert_eq!(q["account"], Value::Null);
        assert!(cx.url_any(0, &|u| u.ends_with("/one")));
        assert!(q["urls"].as_array().unwrap().iter().all(|u| !u.as_str().unwrap().contains('?')));
    });

    case!("username then password on two pages: the first step fetches no password", async {
        cx.fx.reset();
        let r = cx.open("userstep").await;
        assert_eq!(cx.sign(&r).await, status("next-step"));
        assert_eq!(cx.sign(&r).await, status("submitted"));
        let q = cx.requests();
        assert_eq!(q[0]["want"], json!(["username"]));
        assert_eq!(q[1]["want"], json!(["password"]));
        assert_eq!(q[1]["accountKey"], "account-one");
        assert_eq!(cx.post_field(0, "email").as_deref(), Some(USERNAME));
        assert!(cx.posted(1, "pass", PASSWORD), "the value was not posted");
        cx.lane.close(&r).await;
    });

    // Must not fire: a registry's username step, in Japanese. "registry" in the path and the form's id and
    // "registrant" in the field's name are not signing up, and the placeholder says "the address you
    // registered", which holds the word for registering.
    case!("a registry's username step in Japanese is a sign-in step", async {
        cx.fx.reset();
        let r = cx.open("registry-step").await;
        assert_eq!(cx.sign(&r).await, status("next-step"));
        assert_eq!(cx.sign(&r).await, status("submitted"));
        assert_eq!(cx.post_field(0, "registrant_email").as_deref(), Some(USERNAME));
        assert!(cx.posted(1, "pass", PASSWORD), "the value was not posted");
        cx.lane.close(&r).await;
    });

    // Must not fire: "Sparkasse" is a bank's name that ends in "Kasse", the German checkout.
    case!("a button that names a savings bank does not read as paying", async {
        assert_eq!(cx.once("sparkasse").await, status("submitted"));
        assert_eq!(cx.posts().len(), 1);
    });

    case!("password then code, and another account answering a held page is refused", async {
        cx.fx.reset();
        let r = cx.open("passthencode").await;
        assert_eq!(cx.sign(&r).await, status("next-step"));
        cx.control(&json!({"accountKey": "account-two"}));
        assert_eq!(cx.sign(&r).await, status("refused"));
        cx.control(&json!({}));
        assert_eq!(cx.sign(&r).await, status("submitted"));
        assert_eq!(cx.requests()[2]["want"], json!(["code"]));
        assert!(cx.posted(1, "otp", CODE), "the value was not posted");
        cx.lane.close(&r).await;
    });

    for (name, page) in [
        ("a frame", "framed"),
        ("a nested frame", "nested"),
        ("a cross-site frame", "crossframe"),
        ("a shadow root", "shadow"),
        ("no <form>", "noform"),
    ] {
        case!(format!("form in {name}"), async {
            assert_eq!(cx.once(page).await, status("submitted"));
            assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
            if page == "crossframe" {
                assert!(cx.url_any(0, &|u| u.contains("localhost")));
            }
        });
    }

    case!("a form with its button outside it: the sign-in control is found", async {
        cx.fx.reset();
        let r = cx.open("outside").await;
        assert_eq!(cx.sign(&r).await, status("next-step"));
        assert_eq!(cx.requests()[0]["want"], json!(["username"]));
        assert_eq!(cx.post_field(0, "email").as_deref(), Some(USERNAME));
        cx.lane.close(&r).await;
    });

    for (name, page) in [
        ("deep in the page", "deep"),
        (
            "beside a \"Sign in with\" button, disabled until typed in, with the password held back",
            "inertpass",
        ),
    ] {
        case!(format!("a username step with its button {name}"), async {
            cx.fx.reset();
            let r = cx.open(page).await;
            assert_eq!(cx.sign(&r).await, status("next-step"));
            assert_eq!(cx.requests()[0]["want"], json!(["username"]));
            assert_eq!(cx.post_field(0, "email").as_deref(), Some(USERNAME));
            assert_eq!(cx.sign(&r).await, status("submitted"));
            assert!(cx.posted(1, "pass", PASSWORD), "the value was not posted");
            cx.lane.close(&r).await;
        });
    }

    case!("a username step with two sign-in buttons is a wall, not a refusal", async {
        assert_eq!(cx.once("twobuttons").await, status_reason("wall", "no-clear-submit"));
        assert_eq!(cx.requests().len(), 0);
    });

    case!(
        "a username step whose button is named by aria-labelledby (Amazon's Continue) is a sign-in",
        async {
            cx.fx.reset();
            let r = cx.open("labelledby").await;
            assert_eq!(cx.sign(&r).await, status("next-step"));
            assert_eq!(cx.requests()[0]["want"], json!(["username"]));
            assert_eq!(cx.post_field(0, "email").as_deref(), Some(USERNAME));
            cx.lane.close(&r).await;
        }
    );

    case!(
        "an email step whose submit reads \"Continue with email\" beside Google and Apple buttons is a sign-in",
        async {
            cx.fx.reset();
            let r = cx.open("continue-with").await;
            assert_eq!(cx.sign(&r).await, status("next-step"));
            assert_eq!(cx.requests()[0]["want"], json!(["username"]));
            assert_eq!(cx.post_field(0, "email").as_deref(), Some(USERNAME));
            cx.lane.close(&r).await;
        }
    );

    // SR-97: an opted-in call types the authorized address on a site that e-mails a code, and no more.
    case!(
        "passwordlessSite types the address on an email step with no saved login, then stops at the code once",
        async {
            cx.fx.reset();
            cx.control(&json!({"answer": {"status": "none"}}));
            let r = cx.open("emailcode").await;
            let args = json!({"account": ADDRESS, "passwordlessSite": "127.0.0.1"});
            assert_eq!(cx.sign_on(&cx.lane, &r, args).await, status("next-step"));
            assert_eq!(cx.requests()[0]["want"], json!(["username"]));
            assert_eq!(cx.posts().len(), 1);
            assert_eq!(cx.posts()[0].path, "/post/tocode");
            assert_eq!(cx.post_field(0, "email").as_deref(), Some(ADDRESS));
            // The follow-up the `next` text asks for names the page alone: the page, not the call, knows
            // the address was typed.
            let follow_up = json!({});
            assert_eq!(
                cx.sign_on(&cx.lane, &r, follow_up.clone()).await,
                status_reason("wall", "emailed-code")
            );
            // The key the address holds the page under is no vault's: a vault that honours a held key
            // (Bitwarden) would refuse the code step, so none is asked.
            assert_eq!(cx.requests().len(), 1, "a vault was asked on the code step");
            assert_eq!(cx.posts().len(), 1, "the code step sent nothing");
            // A second code step (an authenticator's) is the vault's: asked with no held key.
            assert_eq!(cx.sign_on(&cx.lane, &r, follow_up).await, status("none"));
            assert_eq!(cx.requests().len(), 2);
            assert_eq!(cx.requests()[1]["want"], json!(["code"]));
            assert_eq!(cx.requests()[1]["accountKey"], Value::Null, "the address's key went to a vault");
            cx.lane.close(&r).await;
        }
    );

    // Must not fire: no opt-in, an opt-in for another site, a form that asks for a password, or a code
    // step the address was not typed before.
    for (name, page, args) in [
        ("without the opt-in", "emailcode", json!({"account": ADDRESS})),
        ("for another site", "emailcode", json!({"account": ADDRESS, "passwordlessSite": "claude.ai"})),
        ("on a password form", "one", json!({"account": ADDRESS, "passwordlessSite": "127.0.0.1"})),
        (
            "on a code step it did not reach",
            "code",
            json!({"account": ADDRESS, "passwordlessSite": "127.0.0.1"}),
        ),
    ] {
        case!(format!("passwordlessSite types nothing {name}"), async {
            cx.fx.reset();
            cx.control(&json!({"answer": {"status": "none"}}));
            let r = cx.open(page).await;
            assert_eq!(cx.sign_on(&cx.lane, &r, args).await, status("none"));
            assert_eq!(cx.posts().len(), 0);
            assert!(r.input_values().await.iter().all(|v| v != ADDRESS), "the address was typed");
            cx.lane.close(&r).await;
        });
    }

    case!("passwordlessSite answers another site's code step as the vault does", async {
        cx.fx.reset();
        cx.control(&json!({"answer": {"status": "none"}}));
        let r = cx.open("emailcode").await;
        let args = json!({"account": ADDRESS, "passwordlessSite": "127.0.0.1"});
        assert_eq!(cx.sign_on(&cx.lane, &r, args).await, status("next-step"));
        // The same tab, still held by the address, on a code step on the localhost twin: not the site's.
        let elsewhere = cx.fx.server.twin_url("/sign-in/code");
        r.eval_main(&format!("()=>{{location.href={elsewhere:?};return null}}")).await;
        r.wait_loaded("/sign-in/code").await;
        assert_eq!(cx.sign_on(&cx.lane, &r, json!({})).await, status("none"));
        assert_eq!(cx.requests().len(), 2, "the vault was not asked");
        assert_eq!(cx.requests()[1]["want"], json!(["code"]));
        assert_eq!(cx.requests()[1]["accountKey"], Value::Null, "the address's key went to a vault");
        cx.lane.close(&r).await;
    });

    case!("passwordlessSite: a vault key that reads as the address's is refused", async {
        cx.fx.reset();
        cx.control(&json!({"accountKey": "phantab.passwordless:127.0.0.1:00"}));
        let r = cx.open("emailcode").await;
        let args = json!({"account": ADDRESS, "passwordlessSite": "127.0.0.1"});
        assert_eq!(cx.sign_on(&cx.lane, &r, args).await, status("provider-failed"));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    case!("passwordlessSite leaves a saved login first", async {
        cx.fx.reset();
        let r = cx.open("emailcode").await;
        let args = json!({"account": ADDRESS, "passwordlessSite": "127.0.0.1"});
        assert_eq!(cx.sign_on(&cx.lane, &r, args).await, status("next-step"));
        assert_eq!(cx.post_field(0, "email").as_deref(), Some(USERNAME));
        cx.lane.close(&r).await;
    });

    case!(
        "passwordlessSite without an address, or naming a URL, is refused before a vault is asked or a value typed",
        async {
            cx.fx.reset();
            let r = cx.open("emailcode").await;
            for args in [
                json!({"passwordlessSite": "127.0.0.1"}),
                json!({"account": ADDRESS, "passwordlessSite": "https://127.0.0.1/"}),
            ] {
                assert!(cx.lane.sign("a", &r.id, &args).await.is_err(), "{args}");
            }
            assert!(cx.requests().is_empty() && cx.posts().is_empty());
            cx.lane.close(&r).await;
        }
    );

    case!(
        "a login-link button with its own formaction beside \"Log in\" (Craigslist) is passed over",
        async {
            assert_eq!(cx.once("linkbutton").await, status("submitted"));
            assert_eq!(cx.posts().len(), 1);
            assert_eq!(cx.posts()[0].path, "/post/ok");
            assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        }
    );

    case!("two of the form's own submits with different words are still a wall", async {
        assert_eq!(cx.once("twosubmits").await, status_reason("wall", "no-clear-submit"));
        assert_eq!(cx.requests().len(), 0);
        assert_eq!(cx.posts().len(), 0);
    });

    case!("another form's button is never taken for this form's", async {
        assert_eq!(cx.once("otherform").await, status("submitted"));
        assert_eq!(cx.posts().len(), 1);
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        assert!(!cx.posts()[0].path.contains("wrong"));
    });

    case!(
        "a sign-in form beside a sign-up form (Hacker News's /login) signs in through its own form",
        async {
            assert_eq!(cx.once("beside-signup").await, status("submitted"));
            assert_eq!(cx.posts().len(), 1);
            assert_eq!(cx.posts()[0].path, "/post/ok");
            assert_eq!(cx.post_field(0, "acct").as_deref(), Some(USERNAME));
            assert!(cx.posted(0, "pw", PASSWORD), "the password was not posted");
            assert_eq!(cx.post_field(0, "creating"), None, "the sign-up form's fields were sent");
        }
    );

    case!("a sign-up form above the sign-in form is passed over for the sign-in form", async {
        assert_eq!(cx.once("signup-first").await, status("submitted"));
        assert_eq!(cx.posts().len(), 1);
        assert_eq!(cx.posts()[0].path, "/post/ok");
        assert!(cx.posted(0, "pass", PASSWORD), "the password was not posted");
    });

    case!(
        "a sign-in form with a sign-up widget in another frame signs in: the widget is not typed into",
        async {
            assert_eq!(cx.once("framed-signup").await, status("submitted"));
            assert_eq!(cx.posts().len(), 1);
            assert_eq!(cx.posts()[0].path, "/post/ok");
            assert!(cx.posted(0, "pass", PASSWORD), "the password was not posted");
        }
    );

    case!(
        "a sign-up form on the page and the sign-in form in a frame: the frame's form is signed in",
        async {
            assert_eq!(cx.once("signup-over-framed").await, status("submitted"));
            assert_eq!(cx.posts().len(), 1);
            assert_eq!(cx.posts()[0].path, "/post/ok");
            assert_eq!(cx.post_field(0, "user").as_deref(), Some(USERNAME));
            assert!(cx.posted(0, "pass", PASSWORD), "the password was not posted");
        }
    );

    case!(
        "a returning-customer sign-in beside a checkout's card form (WooCommerce's checkout) signs in",
        async {
            assert_eq!(cx.once("checkout").await, status("submitted"));
            assert_eq!(cx.posts().len(), 1);
            assert_eq!(cx.posts()[0].path, "/post/ok");
            assert_eq!(cx.post_field(0, "username").as_deref(), Some(USERNAME));
            assert!(cx.posted(0, "password", PASSWORD), "the password was not posted");
            assert_eq!(cx.post_field(0, "cardnumber"), None, "the card form's fields were sent");
        }
    );

    case!("a sign-in form beside a payment provider's card frame signs in", async {
        assert_eq!(cx.once("cardframe").await, status("submitted"));
        assert_eq!(cx.posts().len(), 1);
        assert!(cx.posted(0, "pass", PASSWORD), "the password was not posted");
    });

    for (page, reason) in [
        ("change", "new-password"),
        ("noform-signup", "new-password"),
        ("beside-loose", "new-password"),
        ("form-attr", "new-password"),
        ("only-framed-signup", "new-password"),
        ("beside-unmarked", "two-passwords"),
    ] {
        case!(
            format!(
                "/{page}, a new password or a second password that is not another sign-up form's, is still not a sign-in"
            ),
            async {
                let mut want = status_reason("not-a-sign-in", reason);
                want["next"] = json!("browser_sign_up");
                assert_eq!(cx.once(page).await, want);
                assert_eq!(cx.requests().len(), 0);
                assert_eq!(cx.posts().len(), 0);
            }
        );
    }

    case!(
        "the words to go on, to sign up and to sign in another way are read in ten more languages",
        async {
            // What the finder makes of each form, put on a plain page: why it refuses or stops, else the label
            // of the control it would press.
            const FIND: &str = include_str!("../src/page_js/signin_find.js");
            let user = "<input type=email name=email autocomplete=username>";
            let pass = "<input type=password name=p autocomplete=current-password>";
            let mut rows: Vec<(String, &str)> = Vec::new();
            // A username step whose only button says "next": pressed. It was no sign-in step.
            for go in [
                "Siguiente",
                "Suivant",
                "Weiter",
                "Avançar",
                "Avanti",
                "Volgende",
                "Далее",
                "次へ",
                "下一步",
                "다음",
            ] {
                rows.push((format!("<form action=/s>{user}<button>{go}</button></form>"), go));
            }
            // The same step under "sign me in", or the polite form: pressed.
            for go in ["Me connecter", "Connectez-vous", "M’identifier", "Inicie sesión", "Авторизоваться"]
            {
                rows.push((format!("<form action=/s>{user}<button>{go}</button></form>"), go));
            }
            // A password form with a button to sign in and one to sign up: the first. It was a wall.
            for (go, up) in [
                ("Iniciar sesión", "Registrarse"),
                ("Se connecter", "S’inscrire"),
                ("Anmelden", "Registrieren"),
                ("Entrar", "Cadastre-se"),
                ("Accedi", "Registrati"),
                ("Inloggen", "Account aanmaken"),
                ("Войти", "Зарегистрироваться"),
                ("ログイン", "新規登録"),
                ("登录", "注册"),
                ("로그인", "회원가입"),
            ] {
                rows.push((
                    format!("<form action=/s>{user}{pass}<button>{go}</button><button>{up}</button></form>"),
                    go,
                ));
            }
            // A password form whose only button makes an account: refused. It was pressed.
            for up in [
                "Crear cuenta",
                "Créer un compte",
                "Konto erstellen",
                "Criar conta",
                "Iscriviti",
                "Registreren",
                "Создать аккаунт",
                "アカウントを作成",
                "创建账号",
                "계정 만들기",
            ] {
                rows.push((format!("<form action=/s>{user}{pass}<button>{up}</button></form>"), "sign-up"));
            }
            // No form, and beside "continue" a "continue with …": the plain one. It was a wall.
            for (go, with) in [
                ("Continue", "Continue with email"),
                ("Continuar", "Continuar con e-mail"),
                ("Continuer", "Continuer avec un e-mail"),
                ("Weiter", "Weiter mit E-Mail"),
                ("Prosseguir", "Prosseguir com e-mail"),
                ("Continua", "Continua con e-mail"),
                ("Doorgaan", "Doorgaan met e-mail"),
                ("Продолжить", "Продолжить через почту"),
                ("次へ", "メールでログイン"),
                ("下一步", "使用邮箱登录"),
                ("계속", "이메일로 로그인"),
            ] {
                rows.push((
                format!("<div>{user}<button type=button>{go}</button><button type=button>{with}</button></div>"),
                go,
            ));
            }
            // Japanese, Chinese and Korean match inside a label, so "send the verification code" holds the
            // word for "verify": it is left for the button that signs in.
            for (code, go) in
                [("認証コードを送信", "ログイン"), ("获取验证码", "登录"), ("인증번호 받기", "로그인")]
            {
                rows.push((
                format!(
                    "<form action=/s>{user}{pass}<button type=button>{code}</button><button type=button>{go}</button></form>"
                ),
                go,
            ));
            }
            // The check that keeps a newsletter box out reads those languages too, now that "next" is read.
            for (news, go) in [
                ("Suscríbete al boletín", "Siguiente"),
                ("Abonnez-vous à l’infolettre", "Valider"),
                ("Rundbrief abonnieren", "Weiter"),
                ("Assine o boletim", "Avançar"),
                ("Iscriviti", "Avanti"),
                ("Nieuwsbrief", "Verder"),
                ("Подписаться на рассылку", "Далее"),
                ("メルマガ登録", "次へ"),
                ("订阅", "下一步"),
                ("뉴스레터 구독", "다음"),
                // Beside "the address you registered" below: these ask for an address to sign up with.
                ("Inscrivez-vous avec votre e-mail", "Suivant"),
                ("E-mail para cadastro", "Avançar"),
                ("Введите email для регистрации", "Далее"),
                ("Correo para registrarse", "Siguiente"),
                ("가입 시작하기", "다음"),
                ("登録してください", "次へ"),
                ("Faça seu cadastro", "Avançar"),
            ] {
                rows.push((
                format!(
                    "<form action=/s><input type=email name=email placeholder=\"{news}\"><button>{go}</button></form>"
                ),
                "not-sign-in-step",
            ));
            }
            // A whole word only: "Weiterleitung" (a redirect) is not "weiter", nor is ".com" Portuguese "with".
            rows.push((
                format!("<form action=/s>{user}<button>Weiterleitung</button></form>"),
                "not-sign-in-step",
            ));
            rows.push((
            format!("<form action=/s>{user}{pass}<button>Log in to example.com</button><button>Hilfe</button></form>"),
            "Log in to example.com",
        ));
            // A button that pays is no sign-in button in any of them. "Confirm" and "continue" are read now,
            // so a username step under one would be pressed.
            for pay in [
                "Continuar al pago",
                "Valider et payer",
                "Weiter zur Kasse",
                "Confirmar compra",
                "Conferma e paga",
                "Doorgaan naar betalen",
                "Подтвердить и оплатить",
                "注文を確定する",
                "确认支付",
                "결제 계속하기",
                // A noun for the purchase and the pay words German builds into longer ones.
                "Aankoop bevestigen",
                "Weiter zur Zahlungsart",
                "Weiter zum Bezahlvorgang",
                "Continuer vers la caisse",
                "Valider et régler",
                // Dutch builds them too, and an order is "completed" in German and Russian.
                "Betaalopdracht bevestigen",
                "Verder naar betaalmethode",
                "Doorgaan naar betaalwijze",
                "Weiter zum Bestellabschluss",
                "Продолжить оформление заказа",
                // "betaling" and "Kauf" build them as well.
                "Verder naar betalingsgegevens",
                "Betalingsopdracht bevestigen",
                "Weiter zur Kaufabwicklung",
                "Kaufvorgang fortsetzen",
            ] {
                rows.push((format!("<form action=/s>{user}<button>{pay}</button></form>"), "pay-button"));
            }
            // Must not fire: a bank's name is no checkout, and "Zahlen" before more letters is "numbers".
            for go in [
                "Continuer vers la Caisse d’Epargne",
                "Accedi a Cassa di Risparmio",
                "Weiter zum Zahlenrätsel",
                "Weiter zu Kaufland",
            ] {
                rows.push((format!("<form action=/s>{user}<button>{go}</button></form>"), go));
            }
            // The same for a password typed to confirm a purchase, in no form; for a form with two submits;
            // and for one with a single button, which was pressed in every language but English.
            for (pay, other) in [
                ("Kauf bestätigen", "Abbrechen"),
                ("Aankoop bevestigen", "Annuleren"),
                ("确认支付", "取消"),
                ("Betalingsopdracht bevestigen", "Annuleren"),
                ("Kaufabschluss bestätigen", "Abbrechen"),
            ] {
                rows.push((
                    format!(
                        "<div>{pass}<button type=button>{pay}</button><button type=button>{other}</button></div>"
                    ),
                    "pay-button",
                ));
            }
            // "Kostenpflichtig anmelden" registers for something that costs, and "acceder al pago" goes to
            // the payment: neither word says the button signs in.
            for (pay, other) in [
                ("Confirmar y pagar", "Editar pedido"),
                ("Pagar ahora", ""),
                ("Kostenpflichtig anmelden", ""),
                ("Acceder al pago", ""),
            ] {
                let other =
                    if other.is_empty() { String::new() } else { format!("<button>{other}</button>") };
                rows.push((
                    format!("<form action=/s>{user}{pass}<button>{pay}</button>{other}</form>"),
                    "pay-button",
                ));
            }
            // A button that signs in and checks out is marked and still read as a sign-in, as "Sign in and
            // check out" is: whether it is pressed is the guardrails setting's to say. One that signs in and
            // names a payment is no sign-in, as "Log in and pay now" is none.
            for (both, want) in [
                ("Einloggen und zur Kasse", "pays Einloggen und zur Kasse"),
                ("Inloggen en afrekenen", "pays Inloggen en afrekenen"),
                ("ログインしてレジへ進む", "pays ログインしてレジへ進む"),
                ("登录并结算", "pays 登录并结算"),
                ("Iniciar sesión y pagar", "pay-button"),
                ("Se connecter et payer", "pay-button"),
                ("Einloggen und zur Kasse, jetzt kaufen", "pay-button"),
                ("ログインして購入", "pay-button"),
                ("登录并支付", "pay-button"),
                ("로그인 후 결제", "pay-button"),
            ] {
                rows.push((format!("<form action=/s>{user}{pass}<button>{both}</button></form>"), want));
            }
            // Whole words only: "PagBank" is no "pago" and a "página" no "paga", and 支付宝 (Alipay) is a
            // way to sign in.
            rows.push((
                format!("<form action=/s>{user}{pass}<button>Entrar no PagBank</button></form>"),
                "Entrar no PagBank",
            ));
            rows.push((
                format!("<form action=/s>{user}<button>Siguiente página</button></form>"),
                "Siguiente página",
            ));
            rows.push((
                format!(
                    "<form action=/s>{user}{pass}<button>登录</button><button type=button>支付宝登录</button></form>"
                ),
                "登录",
            ));
            // "registry", "registrar" and "registrant" in a form's action or a field's name are not signing
            // up, nor is "the address you registered" in a placeholder.
            for action in ["/registry/session", "/registrar/session"] {
                rows.push((format!("<form action={action}>{user}<button>Next</button></form>"), "Next"));
            }
            rows.push((
                "<form action=/s><input type=email name=registrant_email><button>Next</button></form>"
                    .to_owned(),
                "Next",
            ));
            for (says, go) in [
                ("ご登録のメールアドレス", "Next"),
                ("ご登録のメールアドレス", "次へ"),
                ("请输入注册邮箱", "下一步"),
                ("가입한 이메일", "다음"),
                ("登録時のメールアドレス", "次へ"),
                ("가입 시 입력한 이메일", "다음"),
                ("E-mail cadastrado", "Next"),
                ("E-mail de cadastro", "Avançar"),
                ("Email, указанный при регистрации", "Next"),
                ("Votre e-mail d’inscription", "Next"),
                ("Email di registrazione", "Avanti"),
                ("Correo electrónico de registro", "Next"),
                ("E-Mail-Adresse der Registrierung", "Weiter"),
                // The forms beside those: "of the", "your", and the word for the address set after it.
                ("E-mail do cadastro", "Avançar"),
                ("E-mail usado no cadastro", "Avançar"),
                ("Correo del registro", "Siguiente"),
                ("E-Mail-Adresse Ihrer Registrierung", "Weiter"),
                ("Email della registrazione", "Avanti"),
                ("E-mailadres bij registratie", "Volgende"),
                ("Зарегистрированный e-mail", "Далее"),
                ("登録しているメールアドレス", "次へ"),
                ("登録電話番号", "次へ"),
                ("註冊信箱", "下一步"),
                ("가입 이메일", "다음"),
                ("가입 시에 입력한 이메일", "다음"),
            ] {
                rows.push((
                    format!(
                        "<form action=/s><input type=email name=email placeholder=\"{says}\"><button>{go}</button></form>"
                    ),
                    go,
                ));
            }
            // A noun that only holds a German stem is no way off the form: "Hersteller" (maker) holds
            // "erstell", "Kleinanzeigen" (classifieds) "anzeigen", "Beihilfe" (an allowance) "hilfe". A
            // clinic's front desk, "регистратура", is no registration. Each was a wall.
            for go in [
                "Hersteller-Login",
                "Bei Kleinanzeigen einloggen",
                "Im Beihilfe-Portal anmelden",
                "Войти в регистратуру",
            ] {
                rows.push((format!("<form action=/s>{user}{pass}<button>{go}</button></form>"), go));
            }
            // The words themselves still lead off it: the button beside them is the one pressed.
            for (go, other) in [
                ("Anmelden", "Passwort anzeigen"),
                ("Einloggen", "Login merken"),
                ("Anmelden", "Konto erstellen"),
            ] {
                rows.push((
                    format!(
                        "<form action=/s>{user}{pass}<button>{go}</button><button>{other}</button></form>"
                    ),
                    go,
                ));
            }
            // On a button, "Registrar" is Spanish for signing up, and "Registrar-se" Portuguese with its
            // pronoun. "Entra ID" beside "Sign in" is another way in, not Italian for "sign in".
            for up in ["Registrar", "Registrar-se", "Registrar-me"] {
                rows.push((format!("<form action=/s>{user}{pass}<button>{up}</button></form>"), "sign-up"));
            }
            rows.push((
                format!(
                    "<form action=/s>{user}{pass}<button>Sign in</button><button>Entra ID</button></form>"
                ),
                "Sign in",
            ));
            // "With" the field the form asks for is the form's own submit when nothing else goes on. Each was a wall.
            for (fields, go) in [
                (user.to_owned(), "Continue with email"),
                (user.to_owned(), "Continue with your e-mail address"),
                ("<input name=email autocomplete=username>".to_owned(), "Continue with email"),
                ("<input name=login autocomplete=email>".to_owned(), "Continue with email"),
                ("<input type=email name=login>".to_owned(), "Continue with email"),
                (format!("{user}{pass}"), "Sign in with password"),
            ] {
                rows.push((
                    format!(
                        "<form action=/s>{fields}<button>{go}</button><button type=button>Continue with Google</button><button type=button>Continue with Apple</button></form>"
                    ),
                    go,
                ));
            }
            // The same with no form around the buttons.
            rows.push((
                format!(
                    "<div>{user}<button>Continue with email</button><button>Continue with Google</button><button>Continue with Apple</button></div>"
                ),
                "Continue with email",
            ));
            // A login page badges the way in used before, inside that button (Shopify's login, 2026-12-25).
            // The badge says nothing of what the button does, on this one or on another.
            let badge = "<span style='display:block'>Last used</span>";
            let inline = "<span>Last used</span>";
            for (ours, passkey, go) in [
                (badge, "", "Continue with email\nLast used"),
                (inline, "", "Continue with emailLast used"),
                ("", badge, "Continue with email"),
            ] {
                rows.push((
                    format!(
                        "<form action=/s>{user}<button>Continue with email{ours}</button><button type=button>Sign in with passkey{passkey}</button><button type=button>Continue with Google</button></form>"
                    ),
                    go,
                ));
            }
            rows.push((
                format!("<form action=/s>{user}<button>Continue with Google{badge}</button><button type=button>Continue with Apple</button></form>"),
                "no-clear-submit",
            ));
            // Beside a plain button to go on, "with" the form's own field is another way in, as on main.
            rows.push((
                format!("<form action=/s>{user}<button>Continue with email</button><button>Continue</button></form>"),
                "Continue",
            ));
            // "With" a field the form does not ask for, or anything else, is another way in: alone, no clear submit.
            for (fields, button) in [
                ("<input name=code autocomplete=one-time-code>", "Sign in with password"),
                (user, "Sign in with password"),
                ("<input type=tel name=phone autocomplete=username>", "Continue with email"),
                // A code step beside the email field it was sent to, and a provider before "with email".
                (
                    "<input type=email name=email autocomplete=username><input name=code autocomplete=one-time-code>",
                    "Continue with email",
                ),
                (user, "Continue to Microsoft with email"),
                (user, "Continue with email link"),
                (user, "Continue with phone"),
            ] {
                rows.push((
                    format!("<form action=/s>{fields}<button>{button}</button></form>"),
                    "no-clear-submit",
                ));
            }
            rows.push((
                format!("<form action=/s>{user}<button>Continue with Google</button><button type=button>Continue with Apple</button></form>"),
                "no-clear-submit",
            ));
            let forms: Vec<&str> = rows.iter().map(|(form, _)| form.as_str()).collect();
            let js = format!(
                "()=>{{const find={FIND};return {}.map(h=>{{document.body.innerHTML=h;const o=find(),c=o.control;return o.report.refuse||o.report.wall||(o.report.pays?'pays ':'')+(c?c.innerText:'none');}});}}",
                json!(forms)
            );
            let r = cx.open("blank").await;
            let got = r.eval_main(&js).await;
            let wrong: Vec<_> =
                rows.iter().zip(got.as_array().unwrap()).filter(|((_, want), got)| got != want).collect();
            assert!(wrong.is_empty(), "{} of {} forms: {wrong:#?}", wrong.len(), rows.len());
            cx.lane.close(&r).await;
        }
    );

    case!("no form and no button: a wall, with no fetch", async {
        assert_eq!(cx.once("nobutton").await, status_reason("wall", "no-clear-submit"));
        assert_eq!(cx.requests().len(), 0);
    });

    case!("a React-style field takes the fill, and blanks when the page keeps it", async {
        cx.fx.reset();
        let r = cx.open("react").await;
        assert_eq!(cx.sign(&r).await, status("still-asking"));
        assert!(
            cx.post_field(0, "pass").as_deref() == Some(PASSWORD),
            "the site read the value through its own state"
        );
        assert_eq!(r.eval_main("()=>window.reactState").await, json!(""), "its state was blanked too");
        cx.lane.close(&r).await;
    });

    case!("a site that opens a frame on submit is the next step", async {
        assert_eq!(cx.once("opensframe").await, status("next-step"));
    });

    case!("a field hidden, not removed, after submit is blanked", async {
        cx.fx.reset();
        let r = cx.open("hides").await;
        assert_eq!(cx.sign(&r).await, status("submitted"));
        assert_eq!(r.eval_main("()=>document.querySelector('#p').value").await, json!(""));
        cx.lane.close(&r).await;
    });

    case!("a visible field with a code beside it is the next step, after blanking", async {
        assert_eq!(cx.once("codebeside").await, status("next-step"));
    });

    case!("a code step beside a checkout's card form types the code alone", async {
        assert_eq!(cx.once("code-beside-card").await, status("submitted"));
        assert_eq!(cx.requests()[0]["want"], json!(["code"]), "the card form's email field was asked for");
        assert_eq!(cx.posts().len(), 1);
        assert_eq!(cx.posts()[0].path, "/post/ok");
        assert_eq!(cx.post_field(0, "billing_email"), None);
    });

    for (page, reason) in [
        ("newpass", "new-password"),
        ("twopass", "two-passwords"),
        ("card", "card-fields"),
        ("noform-card", "card-fields"),
        // A payment provider's card frame inside the form sign-in would fill.
        ("card-in-form", "card-fields"),
        // The same frame, whose document keeps a receipt-email form of its own beside its card fields.
        ("card-frame-split", "card-fields"),
        // A form without a button, pressed by one beside a card field in no form.
        ("card-by-button", "card-fields"),
        ("pay", "pay-button"),
        // A password typed to confirm a purchase, in German and in no form.
        ("pay-confirm", "pay-button"),
        ("subscribe", "not-sign-in-step"),
        ("forgot-password", "not-sign-in-step"),
        ("signup", "sign-up"),
        ("blank", "no-field"),
    ] {
        case!(format!("/{page} is not a sign-in, and fetches nothing"), async {
            let mut want = status_reason("not-a-sign-in", reason);
            // A form that asks for a new password names the tool that makes one.
            if ["new-password", "two-passwords", "sign-up"].contains(&reason) {
                want["next"] = json!("browser_sign_up");
            }
            assert_eq!(cx.once(page).await, want);
            assert_eq!(cx.requests().len(), 0);
            assert_eq!(cx.posts().len(), 0);
        });
    }

    // A passkey sign-in that only links to setting one up, beside a Cancel, is still the owner's wall: no
    // offer to skip and no other way in (the must-not pages of the two rules below). These pages open
    // without the passkey watch (`open`, not `open_watched`), so the passkey walls say `no-watch`.
    for (page, want) in [
        ("passkey", passkey_wall("no-watch")),
        ("passkey-create-link", passkey_wall("no-watch")),
        ("captcha", status_reason("wall", "captcha")),
    ] {
        case!(format!("/{page} is a wall"), async {
            assert_eq!(cx.once(page).await, want);
            assert_eq!(cx.requests().len(), 0);
        });
    }

    // A passkey ask on a page that offers another way in (Google's "Try another way", GitHub's links to
    // the authenticator app): the agent can take it, so the answer says so and what to call after it.
    for page in ["passkey-other", "passkey-2fa-links"] {
        case!(format!("/{page}, a passkey ask beside another way in, says so"), async {
            let out = cx.once(page).await;
            let got = (&out["status"], &out["reason"], &out["anotherWay"]);
            assert_eq!(got, (&json!("wall"), &json!("passkey"), &json!(true)), "{out}");
            let next = out["next"].as_str().unwrap_or_default();
            assert!(next.contains("browser_act") && next.contains("browser_sign_in"), "{out}");
            assert_eq!(cx.requests().len(), 0);
        });
    }

    // An offer to set up a passkey or two-step, with a control that goes on without it (Atlassian's
    // security screen after the password), is no wall: there is nothing to sign in on, and after a
    // password it is where the submit went.
    case!("/passkey-offer, an offer to set up a passkey that can be skipped, is no wall", async {
        assert_eq!(cx.once("passkey-offer").await, status_reason("not-a-sign-in", "no-field"));
        assert_eq!(cx.requests().len(), 0);
    });
    case!("a password that lands on an offer to set up a passkey is submitted", async {
        assert_eq!(cx.once("passthenoffer").await, status("submitted"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
    });

    case!("/captcha-frame, a captcha a person can see, is a wall", async {
        assert_eq!(cx.once("captcha-frame").await, status_reason("wall", "captcha"));
        assert_eq!(cx.requests().len(), 0);
        assert_eq!(cx.posts().len(), 0);
    });

    // A visible check the owner has not solved walls; once solved, its box stays but every response field is
    // filled, and the sign-in goes on (auth.tesla.com, 2026-11-06).
    case!("/captcha-unsolved, a visible check with an empty response, is a wall", async {
        assert_eq!(cx.once("captcha-unsolved").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    case!("/captcha-solved, a visible check the owner solved, is not a wall", async {
        assert_eq!(cx.once("captcha-solved").await, status("submitted"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
    });
    // The response fields are read in the document that holds the check: a framed sign-in whose check was
    // solved signs in, and a filled field on the outer page does not hide the framed check still asking.
    case!("/captcha-framed-solved, a framed sign-in's solved check, is not a wall", async {
        assert_eq!(cx.once("captcha-framed-solved").await, status("submitted"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
    });
    case!(
        "/captcha-framed-unsolved, a framed check still asking beside a filled outer field, is a wall",
        async {
            assert_eq!(cx.once("captcha-framed-unsolved").await, status_reason("wall", "captcha"));
            assert_eq!(cx.posts().len(), 0);
        }
    );

    // Only the check's own kind of response field answers for it: a filled reCAPTCHA score token does not
    // make an hCaptcha checkbox solved, while the check's own field counts inside an open shadow root.
    case!("/captcha-other-kind, a check beside another kind's filled field, is a wall", async {
        assert_eq!(cx.once("captcha-other-kind").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    case!("/captcha-shadow-solved, a solved check whose field is in a shadow root, is not a wall", async {
        assert_eq!(cx.once("captcha-shadow-solved").await, status("submitted"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
    });
    // A check scrolled up out of an inner scroller can be scrolled back: it still shows.
    case!("/captcha-scrolled, a check scrolled away inside a dialog, is a wall", async {
        assert_eq!(cx.once("captcha-scrolled").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    // A check slotted into a web component's scroller, scrolled away, can be scrolled back too.
    case!("/captcha-slotted-scrolled, a check slotted into a scrolled shadow scroller, is a wall", async {
        assert_eq!(cx.once("captcha-slotted-scrolled").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    // A right-to-left page starts scrolled to its right end: a check off the left is reached by scrolling.
    case!("/captcha-rtl, a check off the left of a right-to-left page, is a wall", async {
        assert_eq!(cx.once("captcha-rtl").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    // An inner right-to-left scroller starts at its right end, and a column-reverse one at its bottom:
    // a check past their start edge is reached by scrolling, so it still shows.
    case!("/captcha-inner-rtl, a check off the left of a right-to-left scroller, is a wall", async {
        assert_eq!(cx.once("captcha-inner-rtl").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    case!("/captcha-column-reverse, a check above a column-reverse scroller's start, is a wall", async {
        assert_eq!(cx.once("captcha-column-reverse").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });
    // The page's own scroll counts for a check inside a web component's shadow root too.
    case!("/captcha-shadow-scrolled, a check in a shadow root on a scrolled page, is a wall", async {
        assert_eq!(cx.once("captcha-shadow-scrolled").await, status_reason("wall", "captcha"));
        assert_eq!(cx.posts().len(), 0);
    });

    // Invisible widgets ask nothing of a person: the page signs in as if they were not there. That holds
    // for a frame parked far above a long scrolled page too, whether it is placed on the page (only the
    // page's real scroll can bring it back) or fixed (no scroll moves it).
    for page in [
        "captcha-invisible",
        "captcha-zero",
        "captcha-hidden",
        "captcha-offscreen",
        "captcha-parked-long",
        "captcha-parked-fixed",
    ] {
        case!(format!("/{page}, a captcha frame no one can see, is not a wall"), async {
            assert_eq!(cx.once(page).await, status("submitted"));
            assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        });
    }

    // A passkey request waiting is the owner's to answer, whatever the form looks like.
    // The fixtures' passkey pop-up is a stand-in that never calls the browser's own WebAuthn.
    case!("a passkey asked as the page loads is a passkey wall, before anything is asked or filled", async {
        cx.fx.reset();
        let r = cx.open_watched("passkey-onload").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"));
        assert_eq!(cx.requests().len(), 0, "no value fetched");
        assert_eq!(cx.posts().len(), 0);
        assert!(r.input_values().await.iter().all(String::is_empty), "nothing typed under the pop-up");
        cx.lane.close(&r).await;
    });

    case!("a passkey asked after the username step is a passkey wall, not next-step", async {
        // Asked after the page loaded: the request would be asked again with a saved key, and the vault
        // releases none here.
        cx.fx.reset();
        let r = cx.open_watched("passkey-ask").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"));
        assert_eq!(cx.requests()[0]["want"], json!(["username"]));
        assert_eq!(cx.posts().len(), 0, "the page asked for the passkey instead of posting");
        cx.lane.close(&r).await;
    });

    case!("a verification code beside a passkey stays usable, a shop's discount code does not", async {
        cx.fx.reset();
        let r = cx.open_watched("passkey-code").await;
        let said = cx.sign(&r).await;
        assert_eq!(said["status"], "next-step", "{said}");
        assert_eq!(said["reason"], "code-or-passkey", "{said}");
        assert!(r.input_values().await.iter().all(String::is_empty));
        cx.lane.close(&r).await;

        cx.fx.reset();
        let r = cx.open_watched("passkey-code?discount").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"));
        cx.lane.close(&r).await;
    });

    case!("a shop's separate Apply form does not turn a verification field into split digits", async {
        for page in ["passkey-code?first", "passkey-code?last"] {
            cx.fx.reset();
            let r = cx.open_watched(page).await;
            let said = cx.sign(&r).await;
            assert_eq!(said["status"], "next-step", "{page}: {said}");
            assert_eq!(said["reason"], "code-or-passkey", "{page}: {said}");
            assert!(r.input_values().await.iter().all(String::is_empty));
            cx.lane.close(&r).await;
        }
    });

    case!("a discount, a one-time offer and split digits leave the passkey handoff intact", async {
        for page in ["passkey-code?continue", "passkey-code?promo", "passkey-code?once", "passkey-code?split"]
        {
            cx.fx.reset();
            let r = cx.open_watched(page).await;
            assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"), "{page}");
            cx.lane.close(&r).await;
        }
    });

    case!("a discount widget without a form neither offers nor hides verification", async {
        cx.fx.reset();
        let r = cx.open_watched("passkey-code?widget").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"));
        cx.lane.close(&r).await;

        for page in ["passkey-code?widget-first", "passkey-code?widget-last", "passkey-code?widgets"] {
            cx.fx.reset();
            let r = cx.open_watched(page).await;
            let said = cx.sign(&r).await;
            assert_eq!(said["status"], "next-step", "{page}: {said}");
            assert_eq!(said["reason"], "code-or-passkey", "{page}: {said}");
            assert!(r.input_values().await.iter().all(String::is_empty));
            cx.lane.close(&r).await;
        }
    });

    // The page the password lands on asks for a security key, with no field: the owner's to give,
    // not a sign-in done, so it is never reported as submitted.
    case!("a password that lands on a security-key step is a passkey wall, not submitted", async {
        cx.fx.reset();
        let r = cx.open_watched("passthenkey").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("no-control"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        cx.lane.close(&r).await;
    });

    // A saved passkey signs in where the host allows it (README § When a site wants your passkey,
    // THREAT-MODEL SR-93): the fixture key for `localhost`, on `sign-in/passkey-site` on the localhost
    // twin. The page's own stand-in never answers; only the sign-in's armed key does, and the page checks
    // its assertion. The fake provider releases it only on `keyed`, as the vault's Bitwarden source does.
    let saved = |user: &str, counter: u32| {
        json!({"values": {"passkey": {"credentialId": PASSKEY_ID, "rpId": "localhost", "userHandle": user,
            "privateKey": PASSKEY_KEY, "counter": counter}}})
    };
    let key_site = cx.fx.server.twin_url("/sign-in/passkey-site");
    let said = "()=>[location.pathname, document.getElementById('said')?.textContent ?? null]";
    let keyed = cx.lane.releasing_passkeys();
    case!("a saved passkey signs in on its own site, asked for alone", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]), "the page took the assertion");
        let asked = cx.requests();
        assert_eq!(asked.len(), 1);
        assert_eq!((&asked[0]["want"], &asked[0]["urls"]), (&json!(["passkey"]), &json!([key_site])));
        assert_eq!(cx.posts().len(), 0);
        let forms = passkey_leak_forms();
        for entry in walk(cx.fx.runtime.path()) {
            if entry.file_name().is_some_and(|n| n == "provider.json") {
                continue;
            }
            let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap_or_default()).into_owned();
            assert!(find_leak(&text, &forms).is_none(), "{} holds the key", entry.display());
        }
        cx.lane.close(&r).await;
    });

    case!("direct passkey on a mixed login form never requests or posts a password", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?after=feed")).await;
        // Adding an empty test authenticator without enabling the domain first fails if Chrome
        // has gone back to the OS picker. Check without ever opening a native prompt.
        let quiet = async || {
            let page = r.page();
            let probe = page
                .send(
                    "WebAuthn.addVirtualAuthenticator",
                    json!({"options":{"protocol":"ctap2","transport":"internal"}}),
                )
                .await
                .unwrap();
            page.send(
                "WebAuthn.removeVirtualAuthenticator",
                json!({"authenticatorId":probe["authenticatorId"]}),
            )
            .await
            .unwrap();
        };
        quiet().await;
        // A form and a separate passkey button below the fold, as on GitHub.
        r.eval_main(r#"() => {
            document.querySelector('button').insertAdjacentHTML('beforebegin',
                '<form method="post" action="/post/wrong"><input name="user" autocomplete="username"><input name="pass" type="password"><button>Sign in</button></form><div style="height:1200px"></div>');
            return true;
        }"#).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]));
        assert_eq!(r.eval_main("()=>document.body.innerText.includes('Support passkey-only')").await, true);
        let asked = cx.requests();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0]["want"], json!(["passkey"]));
        quiet().await;
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
    });

    // PayPal (2026-12-26): the site took the key and kept its login form up for seconds while it signed in.
    // The form was read as another step, which sends an agent to press or call again.
    let beside = r#"() => {
        document.querySelector('button').insertAdjacentHTML('beforebegin',
            '<form method="post" action="/post/wrong"><input name="user" autocomplete="username"><input name="pass" type="password"><button>Log in</button></form>');
        return true;
    }"#;
    let direct = json!({"passkeyOnly":true});
    case!("a passkey page that keeps its form up while the site signs in is waited for", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?slow=2500")).await;
        r.eval_main(beside).await;
        assert_eq!(cx.sign_on(&keyed, &r, direct.clone()).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]));
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
        // With no form beside it, the passkey button still showing is no second ask either.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?slow=2500")).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]));
        cx.lane.close(&r).await;
    });

    case!("a passkey page whose form stays says to read it again before another call", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?slow=60000")).await;
        r.eval_main(beside).await;
        let said = cx.sign_on(&keyed, &r, direct.clone()).await;
        assert_eq!((&said["status"], &said["reason"]), (&json!("submitted"), &json!("form-still-shown")));
        assert!(said["next"].as_str().is_some_and(|n| n.contains("again yet")), "{said}");
        assert_eq!(cx.requests().len(), 1);
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
    });

    case!("a passkey page that asks for a code in place is a next step", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?after=code&slow=1500")).await;
        r.eval_main(beside).await;
        let said = cx.sign_on(&keyed, &r, direct.clone()).await;
        assert_eq!(said["status"], "next-step", "{said}");
        assert_eq!(
            r.eval_main("()=>!!document.querySelector('[name=otp]')").await,
            true,
            "it waited for the step"
        );
        cx.lane.close(&r).await;
    });

    case!("a new document on the passkey page's path is a next step, a lost link included", async {
        for lost in [false, true] {
            cx.fx.reset();
            cx.control(&saved(PASSKEY_USER, 0));
            let r = cx.lane.open_counted("a", &format!("{key_site}?after=same&slow=2000")).await;
            r.eval_main(beside).await;
            let drop_link = async {
                if lost {
                    let taken = "()=>document.getElementById('said').dataset.taken ?? null";
                    let until = Instant::now() + Duration::from_secs(20);
                    while r.eval_main(taken).await != "yes" {
                        assert!(Instant::now() < until, "the site never took the key");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    // Past the look that sees the key taken (every 200 ms), and before the page moves on.
                    tokio::time::sleep(Duration::from_millis(700)).await;
                    r.detach().await;
                }
            };
            let (said, ()) = tokio::join!(cx.sign_on(&keyed, &r, direct.clone()), drop_link);
            assert_eq!(said["status"], "next-step", "lost {lost}: {said}");
            assert_eq!(r.eval_main("()=>location.search").await, "?step=password", "lost {lost}");
            assert!(cx.posts().is_empty());
            cx.lane.close(&r).await;
        }
    });

    case!("a passkey button that opens its page again to ask is still waited for", async {
        // The new document asks as it loads, of a stand-in that never answers (docs/TESTING.md § 4 rule 8):
        // the wall tells that its request was seen and waited on, not taken for a second prompt.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        let again = "()=>{ document.querySelector('button').onclick = () => { location.search = '?onload=1'; }; \
            return true; }";
        r.eval_main(again).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, passkey_wall("not-asked"));
        assert_eq!(r.eval_main("()=>location.search").await, "?onload=1");
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
    });

    case!("direct passkey followed by an actual security key prompt still says asked-again", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?after=key")).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, passkey_wall("asked-again"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/securitykey", null]));
        cx.lane.close(&r).await;
    });

    case!("direct passkey without a button never falls back to the login form", async {
        cx.fx.reset();
        let r = cx.open_watched("one").await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, passkey_wall("no-control"));
        assert_eq!(cx.requests().len(), 0);
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
    });

    // Shopify's login (2026-12-25): a passkey button beside a form with no clear submit.
    let unclear = r#"() => {
        document.querySelector('button').insertAdjacentHTML('beforebegin',
            '<form method="post" action="/post/wrong"><input type="email" name="user" autocomplete="username"><button>Continue with Google</button><button>Continue with phone</button></form>');
        return true;
    }"#;
    case!("direct passkey does not need the form's own submit to be clear", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        r.eval_main(unclear).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status_reason("wall", "no-clear-submit"));
        assert_eq!(cx.requests().len(), 0, "without passkeyOnly the form's wall stands");
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]));
        assert_eq!(cx.requests()[0]["want"], json!(["passkey"]));
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
        // Such a form kept up while the site signs in is waited for too.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?slow=2500")).await;
        r.eval_main(unclear).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]));
        cx.lane.close(&r).await;
    });

    case!("direct passkey still stops at a form that pays", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        r.eval_main(&unclear.replace("Continue with phone", "Pay now")).await;
        assert_eq!(
            cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await,
            status_reason("not-a-sign-in", "pay-button")
        );
        assert_eq!(cx.requests().len(), 0);
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/passkey-site", ""]), "never pressed");
        cx.lane.close(&r).await;
    });

    // PayPal's password page (2026-12): the login holds a passkey and no password, and the page has no
    // passkey button. The site asked for no passkey, so the answer does not say it did.
    case!("a login with a passkey alone, on a page that asks only for a password, says so", async {
        cx.fx.reset();
        let only = json!({"answer": {"status": "wall", "reason": "passkey"}});
        let handed = || cx.lane.hand_offs.load(Ordering::SeqCst);
        let before = handed();
        // On a page the agent opened, and on a tab of the owner's, which runs no passkey watch.
        for watched in [true, false] {
            cx.control(&only);
            let r = if watched { cx.open_watched("one").await } else { cx.open("one").await };
            assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, passkey_wall("passkey-only-login"));
            assert!(cx.posts().is_empty());
            assert_eq!(handed(), before, "not handed over as a site that wants a passkey");
            cx.lane.close(&r).await;
        }
        // A command provider's wall stays the owner's (docs/VAULTS.md): phantab knows no more of its login.
        cx.control(&only);
        let r = cx.open_watched("one").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("no-control"));
        assert_eq!(handed(), before + 1);
        cx.lane.close(&r).await;
        // So does a page that asks for a passkey itself.
        cx.fx.reset();
        let r = cx.open_watched("passkey-onload").await;
        assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"));
        assert_eq!(handed(), before + 2);
        cx.lane.close(&r).await;
    });

    case!("a passkey the site turns down is the owner's wall again", async {
        cx.fx.reset();
        cx.control(&saved("b3RoZXI", 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, passkey_wall("asked-again"));
        let [path, text] = r.eval_main(said).await.as_array().cloned().unwrap().try_into().unwrap();
        assert_eq!((path, text), (json!("/sign-in/passkey-site"), json!("That passkey did not sign you in")));
        cx.lane.close(&r).await;
    });

    // PayPal (2026-12-25): a saved user handle phantab cannot use refused the whole key. The key loads
    // without it: a site that names the key signs in, and one that does not says which field it was.
    case!("a saved passkey with an unusable user handle signs in where the site names the key", async {
        let long = "A".repeat(88);
        for (handle, why) in [("not base64!", "key-shape-user"), (long.as_str(), "key-shape-user-long")] {
            cx.fx.reset();
            cx.control(&saved(handle, 0));
            let r = cx.lane.open_counted("a", &format!("{key_site}?named=1")).await;
            assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, status("submitted"));
            assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]), "{why}");
            cx.lane.close(&r).await;
            let r = cx.lane.open_counted("a", &key_site).await;
            assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, passkey_wall(why));
            assert_eq!(r.eval_main("()=>location.pathname").await, json!("/sign-in/passkey-site"));
            cx.lane.close(&r).await;
        }
        // A site that took the key and then wants another, and a page that never asked, keep their words.
        cx.fx.reset();
        cx.control(&saved("not base64!", 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?named=1&after=key")).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, passkey_wall("asked-again"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/securitykey", null]));
        cx.lane.close(&r).await;
        let r = cx.lane.open_counted("a", &key_site).await;
        r.eval_main("()=>{ document.querySelector('button').onclick = null; return true; }").await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({"passkeyOnly":true})).await, passkey_wall("not-asked"));
        cx.lane.close(&r).await;
    });

    case!("a saved passkey for another site never loads", async {
        // 127.0.0.1 is not under `localhost`: the wall goes to the owner before anything is armed or
        // pressed.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &cx.fx.url("passkey-site")).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, passkey_wall("other-site"));
        assert_eq!(cx.requests().len(), 1);
        assert_eq!(
            r.eval_main(said).await,
            json!(["/sign-in/passkey-site", ""]),
            "the page was never pressed"
        );
        cx.lane.close(&r).await;
    });

    case!("a passkey wall names the logins to pick from", async {
        for (answer, args, why) in [
            (json!({"status": "ambiguous", "count": 2}), json!({"passkeyOnly": true}), "several-logins"),
            (json!({"status": "none"}), json!({"passkeyOnly": true, "account": "b@mail.test"}), "no-login"),
        ] {
            cx.fx.reset();
            cx.control(&json!({ "answer": answer }));
            let r = cx.lane.open_counted("a", &key_site).await;
            let mut want = passkey_wall(why);
            want["logins"] = json!([{"username": "a@mail.test", "passkey": true}]);
            assert_eq!(cx.sign_on(&keyed, &r, args).await, want);
            assert_eq!(
                r.eval_main(said).await,
                json!(["/sign-in/passkey-site", ""]),
                "the page was never pressed"
            );
            cx.lane.close(&r).await;
        }
    });

    case!("a saved passkey that counts is the owner's to give", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 3));
        let r = cx.lane.open_counted("a", &key_site).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, passkey_wall("key-counts"));
        assert_eq!(
            r.eval_main(said).await,
            json!(["/sign-in/passkey-site", ""]),
            "the page was never pressed"
        );
        cx.lane.close(&r).await;
    });

    case!("a saved passkey answers a request the page made as it loaded, after one GET reload", async {
        // The page asked before any key was armed; Chrome does not move a waiting request, so the
        // sign-in arms first and opens the page's own URL again.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let onload = format!("{key_site}?onload=1");
        let r = cx.lane.open_counted("a", &onload).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]), "the page took the assertion");
        let asked = cx.requests();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            (&asked[0]["want"], &asked[0]["urls"]),
            (&json!(["passkey"]), &json!([key_site])),
            "the URL without its query"
        );
        assert_eq!(cx.posts().len(), 0, "nothing posted, the reload included");
        cx.lane.close(&r).await;
    });

    case!("a passkey request made as a page with a fragment loaded is asked again where it is", async {
        // A GET of an address with a fragment may only move within the document, which asks nothing
        // again: opened again, the sign-in would wait for a request that never comes. The request is
        // asked again where it is instead, and the document that made it checks the answer.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?onload=1#step")).await;
        let mark = "()=>{ const verify = crypto.subtle.verify.bind(crypto.subtle); \
            crypto.subtle.verify = (...a) => { sessionStorage.setItem('kept', '1'); return verify(...a); }; \
            return true; }";
        r.eval_main(mark).await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]), "the page took the assertion");
        assert_eq!(
            r.eval_main("()=>sessionStorage.getItem('kept')").await,
            json!("1"),
            "the document that asked checked the answer itself"
        );
        let asked = cx.requests();
        assert_eq!(asked.len(), 1);
        assert_eq!((&asked[0]["want"], &asked[0]["urls"]), (&json!(["passkey"]), &json!([key_site])));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    // Opened again only where a GET shows the same page and the request is the page's own, made as it
    // loaded. Any other request the main document waits on is asked again where it is, past the
    // stand-in: a reload would throw the page's state away or send its form again.
    let post_to = "(to)=>{ const f = document.createElement('form'); f.method = 'post'; f.action = to; \
        document.body.append(f); f.submit(); return true; }";
    let submit = |to: &str| format!("()=>({post_to})({})", json!(to));
    case!(
        "a passkey request the page made after it loaded is asked again with the saved key, no reload",
        async {
            cx.fx.reset();
            cx.control(&saved(PASSKEY_USER, 0));
            let r = cx.lane.open_counted("a", &key_site).await;
            r.wait_loaded("/sign-in/passkey-site").await;
            // The page's own button, pressed as the agent would: its request waits on the stand-in. Only
            // this document marks the session as it checks the answer; a document opened again would not.
            let pressed = "()=>{ const verify = crypto.subtle.verify.bind(crypto.subtle); \
            crypto.subtle.verify = (...a) => { sessionStorage.setItem('kept', '1'); return verify(...a); }; \
            document.querySelector('button').click(); return true; }";
            r.eval_main(pressed).await;
            assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
            assert_eq!(
                r.eval_main(said).await,
                json!(["/sign-in/landed", null]),
                "the page took the assertion"
            );
            assert_eq!(
                r.eval_main("()=>sessionStorage.getItem('kept')").await,
                json!("1"),
                "the pressed document itself checked the answer: it was not opened again"
            );
            let asked = cx.requests();
            assert_eq!(asked.len(), 1);
            assert_eq!((&asked[0]["want"], &asked[0]["urls"]), (&json!(["passkey"]), &json!([key_site])));
            assert_eq!(cx.posts().len(), 0);
            cx.lane.close(&r).await;
        }
    );

    case!(
        "a passkey request its stand-in answers as the re-ask closes it signs in, not handed over",
        async {
            // The stand-in answers with the browser's own `get`, to the armed key, once the re-ask gives
            // it up: the page's request is answered before the re-ask's last step, which then asks nothing.
            // The page is signing in, so the answer is what it shows next, never `asked-late`.
            cx.fx.reset();
            cx.control(&saved(PASSKEY_USER, 0));
            let r = cx.lane.open_counted("a", &format!("{key_site}?answers=1")).await;
            r.wait_loaded("/sign-in/passkey-site").await;
            let pressed = "()=>{ const verify = crypto.subtle.verify.bind(crypto.subtle); \
            crypto.subtle.verify = (...a) => { sessionStorage.setItem('kept', '1'); return verify(...a); }; \
            document.querySelector('button').click(); return true; }";
            r.eval_main(pressed).await;
            assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
            assert_eq!(
                r.eval_main(said).await,
                json!(["/sign-in/landed", null]),
                "the page took the assertion"
            );
            assert_eq!(
                r.eval_main("()=>sessionStorage.getItem('kept')").await,
                json!("1"),
                "the pressed document took its stand-in's answer"
            );
            assert_eq!(cx.requests().len(), 1);
            assert_eq!(cx.posts().len(), 0);
            cx.lane.close(&r).await;
        }
    );

    case!("a page its stand-in signs in to another document on the same path is a next step", async {
        // The new document's counts start at none, and its path is the old one's: neither says "no".
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?answers=1&after=same")).await;
        r.wait_loaded("/sign-in/passkey-site").await;
        r.eval_main("()=>{ document.querySelector('button').click(); return true; }").await;
        let said = cx.sign_on(&keyed, &r, json!({})).await;
        assert_eq!(said["status"], "next-step", "{said}");
        assert_eq!(r.eval_main("()=>location.search").await, "?step=password");
        assert_eq!(cx.requests().len(), 1);
        assert!(cx.posts().is_empty());
        cx.lane.close(&r).await;
    });

    case!(
        "a passkey request a frame made as it loaded is the owner's: the page is not opened again",
        async {
            // Only the main frame goes direct, and a frame's own load may follow a step taken in it.
            cx.fx.reset();
            cx.control(&saved(PASSKEY_USER, 0));
            let r = cx.lane.open_counted("a", &key_site).await;
            r.wait_loaded("/sign-in/passkey-site").await;
            r.eval_main(
                "()=>{ window.kept = 1; const f = document.createElement('iframe'); \
             f.src = '/sign-in/passkey-site?onload=1'; document.body.append(f); return true; }",
            )
            .await;
            let framed = "()=>{ try { return document.querySelector('iframe').contentWindow.__phantabPasskeys.read(); } \
            catch (e) { return null; } }";
            for _ in 0..50 {
                if r.eval_main(framed).await["pending"] == json!(1) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(r.eval_main(framed).await["loading"], json!(1), "the frame asked as it loaded");
            assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, passkey_wall("asked-late"));
            assert_eq!(cx.requests().len(), 0);
            assert_eq!(
                r.eval_main("()=>window.kept ?? null").await,
                json!(1),
                "the page was not opened again"
            );
            cx.lane.close(&r).await;
        }
    );

    case!("a passkey page a form's POST showed is asked again where it is, never opened again", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        r.eval_main(&submit("/post/topasskey?onload=1")).await;
        r.wait_loaded("/post/topasskey").await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]), "the page took the assertion");
        assert_eq!(cx.requests().len(), 1);
        assert_eq!(cx.posts().len(), 1, "the form was sent once, and its page never loaded again");
        cx.lane.close(&r).await;
    });

    case!("a passkey page a redirect brought after a form's POST is opened again and signs in", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        r.eval_main(&submit("/redirect?status=303&to=%2Fsign-in%2Fpasskey-site%3Fonload%3D1")).await;
        r.wait_loaded("/sign-in/passkey-site").await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, status("submitted"));
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/landed", null]), "the page took the assertion");
        assert_eq!(cx.requests().len(), 1);
        assert_eq!(cx.posts().len(), 1, "the form was sent once");
        cx.lane.close(&r).await;
    });

    case!("a passkey reload that lands elsewhere is the owner's wall", async {
        // The address the page shows now redirects (a step that expired): nothing is observed there.
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &format!("{key_site}?onload=1")).await;
        r.eval_main(
            "()=>{ history.replaceState(null, '', '/redirect?to=%2Fsign-in%2Flanded'); return true; }",
        )
        .await;
        assert_eq!(cx.sign_on(&keyed, &r, json!({})).await, passkey_wall("reopen-failed"));
        assert_eq!(cx.requests().len(), 1);
        cx.lane.close(&r).await;
    });

    case!("a command provider that does not release passkeys is never asked for one", async {
        cx.fx.reset();
        cx.control(&saved(PASSKEY_USER, 0));
        let r = cx.lane.open_counted("a", &key_site).await;
        assert_eq!(cx.sign(&r).await, passkey_wall("vault-cannot-release"));
        assert_eq!(cx.requests().len(), 0);
        assert_eq!(r.eval_main(said).await, json!(["/sign-in/passkey-site", ""]));
        cx.lane.close(&r).await;
    });

    case!(
        "with saved passkeys off (guardrails light or full) the wall is handed over, nothing asked",
        async {
            cx.fx.reset();
            cx.control(&saved(PASSKEY_USER, 0));
            let off = keyed.without_passkeys();
            let r = cx.lane.open_counted("a", &key_site).await;
            assert_eq!(cx.sign_on(&off, &r, json!({})).await, passkey_wall("passkeys-off"));
            assert_eq!(cx.requests().len(), 0);
            assert_eq!(r.eval_main(said).await, json!(["/sign-in/passkey-site", ""]));
            cx.lane.close(&r).await;
        }
    );

    case!("A->C->A framing names C to the provider", async {
        cx.fx.reset();
        cx.control(&json!({"wallIfUrl": "localhost"}));
        let r = cx.open("aca").await;
        for _ in 0..50 {
            if r.page().frames().len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(cx.sign(&r).await, status_reason("wall", "form-posts-elsewhere"));
        assert!(cx.url_any(0, &|u| u.contains("localhost")));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    case!("action=\"javascript:void(0)\" is left out and submits through the page script", async {
        assert_eq!(cx.once("jsaction").await, status("submitted"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        assert!(!cx.url_any(0, &|u| u.starts_with("javascript")));
    });

    case!("<input name=action> and <input name=method> do not hide the real attributes", async {
        assert_eq!(cx.once("actionfield").await, status("submitted"));
        assert_eq!(cx.posts()[0].path, "/post/ok");
        assert!(cx.url_any(0, &|u| u.ends_with("/post/ok")));
    });

    // SR-34: markup that shadows a form's or the document's own properties, and a page that replaces the
    // builtins the sign-in scripts use, change nothing they read: the scripts run in the isolated world
    // and read through its prototypes.
    for page in ["clobber-base", "clobber-id", "tamper"] {
        case!(format!("/{page}: the action is still read, and a cross-site one still named"), async {
            cx.fx.reset();
            cx.control(&json!({"wallIfUrl": "localhost"}));
            let r = cx.open(page).await;
            assert_eq!(cx.sign(&r).await, status_reason("wall", "form-posts-elsewhere"));
            assert!(cx.url_any(0, &|u| u.contains("localhost")));
            assert_eq!(cx.posts().len(), 0);
            cx.lane.close(&r).await;
        });
    }

    case!("/clobber-get: <input name=getAttribute> does not turn off the GET stop", async {
        assert_eq!(cx.once("clobber-get").await, status_reason("wall", "form-posts-in-the-clear"));
        assert_eq!(cx.posts().len(), 0);
    });

    case!("/clobber-doc: <img name=body> and the like on the document change nothing", async {
        assert_eq!(cx.once("clobber-doc").await, status("submitted"));
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
    });

    case!(
        "/form-button: a <form role=button> whose fields shadow what the scan and the aim read is still pressed",
        async {
            assert_eq!(cx.once("form-button").await, status("submitted"));
            assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        }
    );

    // A press that never happened is not a send: the fields are blanked, nothing is posted, and the
    // account is not stopped, so the next sign on the same page goes through.
    case!(
        "/rerender: a button replaced before the press is no send, and the next sign goes through",
        async {
            cx.fx.reset();
            let r = cx.open("rerender").await;
            assert_eq!(cx.sign(&r).await, status("not-ready"));
            assert_eq!(cx.posts().len(), 0);
            assert_eq!(cx.sign(&r).await, status("submitted"));
            assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
            cx.lane.close(&r).await;
        }
    );

    // An echo into the URL's query, the DOM, the hash as base64, or the DOM past clobbered globals: the
    // call goes on, the page stays, and the echo redacts every form the page shows.
    for page in ["leak-url", "leak-dom", "leak-hash", "leak-clobber"] {
        case!(format!("/{page}: an echo is found, redacted, and the call goes on"), async {
            cx.fx.reset();
            let r = cx.open(page).await;
            let signed = cx.sign(&r).await;
            cx.echoed(&r, &signed).await;
            assert_eq!(cx.posts().len(), 0);
            cx.lane.close(&r).await;
        });
    }

    case!("/unresolved: a form action that is not a URL is refused, never skipped", async {
        assert_eq!(cx.once("unresolved").await, status("refused"));
        assert_eq!(cx.requests().len(), 0);
        assert_eq!(cx.posts().len(), 0);
    });

    // T8: a frame inside the control is what a press there would land on, so the click is not sent; the
    // aim sees one in the light tree or an open shadow root, the locator click's check one in a closed one.
    // Another site's frame laid over the button with `pointer-events: none` (`overframe`) is refused too:
    // a known false refusal (SR-34), since Chrome could route the press into it.
    for page in ["aimframe", "closedframe", "overframe"] {
        case!(format!("/{page}: a frame over the button is a wall, and nothing is pressed"), async {
            assert_eq!(cx.once(page).await, status_reason("wall", "no-clear-submit"));
            assert_eq!(cx.posts().len(), 0);
        });
    }

    case!("a form whose action leaves is named to the provider", async {
        cx.fx.reset();
        cx.control(&json!({"wallIfUrl": "localhost"}));
        let r = cx.open("leaves").await;
        assert_eq!(cx.sign(&r).await, status_reason("wall", "form-posts-elsewhere"));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    case!("a page or form address that is not secure is refused before fetching", async {
        assert_eq!(cx.once("plainhttp").await, status("refused"));
        assert_eq!(cx.requests().len(), 0);
        let strict = cx.lane.with(Some(cx.fx.provider()), phantab::signin::Options::default());
        let r = cx.open("one").await;
        assert_eq!(cx.sign_on(&strict, &r, json!({})).await, status("refused"));
        cx.lane.close(&r).await;
    });

    case!("a navigation between asking and filling fills nothing", async {
        cx.fx.reset();
        cx.control(&json!({"delayMs": 1500}));
        let r = cx.open("moves").await;
        assert_eq!(cx.sign(&r).await, status("not-ready"));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    for page in ["getform", "getshadow"] {
        case!(format!("/{page}: an unintercepted GET is stopped"), async {
            assert_eq!(cx.once(page).await, status_reason("wall", "form-posts-in-the-clear"));
            assert_eq!(cx.posts().len(), 0);
        });
    }

    case!("a site that echoes the value: an agent page stays open, redacted", async {
        cx.fx.reset();
        let r = cx.open("echo").await;
        let signed = cx.sign(&r).await;
        cx.echoed(&r, &signed).await;
        assert!(cx.lane.tab_open(r.target()).await, "the agent page stays open");
        assert_eq!(cx.posts().len(), 1);
        // The account is not stopped: the next sign-in on the site goes through.
        assert_eq!(cx.once("one").await, status("submitted"));
        cx.lane.close(&r).await;
    });

    case!("a site that echoes the value: an owner tab stays the agent's, redacted", async {
        cx.fx.reset();
        let r = cx.lane.attach_owner_tab("a", &cx.fx.url("echo")).await;
        let signed = cx.sign(&r).await;
        cx.echoed(&r, &signed).await;
        assert!(cx.lane.tab_open(r.target()).await, "the owner's tab stays open");
        cx.lane.close(&r).await;
    });

    case!("a site that ignores untrusted input is one send, then the account stops until cleared", async {
        cx.fx.reset();
        let r = cx.open("ignores").await;
        assert_eq!(cx.sign(&r).await, status("still-asking"));
        assert_eq!(cx.posts().len(), 1);
        assert_eq!(cx.sign(&r).await, status_reason("stopped", "rejected"));
        assert_eq!(cx.posts().len(), 1);
        assert_eq!(cx.requests().len(), 1, "a stopped host fetches nothing");
        assert_eq!(clear_guard(&cx.fx.guard(), "127.0.0.1").await.unwrap(), json!({"cleared": 1}));
        assert_eq!(cx.sign(&r).await, status("still-asking"));
        assert_eq!(cx.posts().len(), 2);
        cx.lane.close(&r).await;
    });

    case!("a page that comes back asking is still-asking, not another step", async {
        assert_eq!(cx.once("wrong").await, status("still-asking"));
    });

    case!("limits: 2 password sends an hour, 6 a day, and a username step does not count", async {
        cx.fx.reset();
        let r = cx.open("one").await;
        for _ in 0..2 {
            assert_eq!(cx.sign(&r).await, status("submitted"));
            r.page().goto(&cx.fx.url("one"), Duration::from_secs(30)).await.unwrap();
        }
        assert_eq!(cx.sign(&r).await, status_reason("stopped", "limit"));
        assert_eq!(cx.posts().len(), 2);
        let guard = |submits: Vec<String>| {
            json!({"version": 1, "accounts": {"account-one": {"hosts": ["127.0.0.1"], "stopped": null, "submits": submits}}})
                .to_string()
        };
        let old = now_millis() - 2 * 3_600_000;
        std::fs::write(cx.fx.guard(), guard((0..6).map(|i| iso(old - i * 60_000)).collect())).unwrap();
        assert_eq!(cx.sign(&r).await, status_reason("stopped", "limit"));
        let day = now_millis() - 25 * 3_600_000;
        std::fs::write(cx.fx.guard(), guard((0..6).map(|i| iso(day - i)).collect())).unwrap();
        assert_eq!(cx.sign(&r).await, status("submitted"), "the day limit clears itself");
        cx.lane.close(&r).await;
    });

    case!("a damaged guard file refuses all, until sign-in-clear all", async {
        cx.fx.reset();
        std::fs::write(cx.fx.guard(), "{not json").unwrap();
        let r = cx.open("one").await;
        assert_eq!(cx.sign(&r).await, status_reason("stopped", "guard-file"));
        assert_eq!(cx.requests().len(), 0);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_phantab"))
            .args(["sign-in-clear", "all"])
            .env("PHANTAB_RUNTIME", cx.fx.runtime.path())
            .env("PHANTAB_CLIENT", "")
            // The owner's terminal and what they type back, in a test build (stdin is a pipe here).
            .env("PHANTAB_TEST_TERMINAL", "1")
            .env("PHANTAB_TEST_TYPED", "all")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("all"));
        assert_eq!(cx.sign(&r).await, status("submitted"));
        cx.lane.close(&r).await;
    });

    case!("a normal detach after submit classifies as usual", async {
        cx.fx.reset();
        let r = cx.open("detaching").await;
        let result = cx.sign_with_hook(&r, || r.detach()).await;
        assert_eq!(result, status("submitted"));
        cx.lane.close(&r).await;
    });

    case!("a detach with no re-attach is unknown, and stops the account", async {
        cx.fx.reset();
        let r = cx.open("detaching").await;
        let result = cx
            .sign_with_hook(&r, || async {
                r.fail_recover(true);
                r.detach().await;
            })
            .await;
        assert_eq!(result, status("unknown"));
        r.fail_recover(false);
        r.recover().await.unwrap();
        r.page().goto(&cx.fx.url("detaching"), Duration::from_secs(30)).await.unwrap();
        assert_eq!(cx.sign(&r).await, status_reason("stopped", "unknown"));
        cx.lane.close(&r).await;
    });

    // In the owner's Chrome a hidden page re-attaches now and then, and every handle from before dies with
    // the old link.
    case!("a re-attach while the provider answers: the page is read again and filled once", async {
        cx.fx.reset();
        cx.control(&json!({"delayMs": 800}));
        let r = cx.open("one").await;
        let detach = async {
            let end = Instant::now() + Duration::from_secs(5);
            while cx.requests().is_empty() && Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            r.detach().await;
        };
        let (result, ()) = tokio::join!(cx.sign(&r), detach);
        assert_eq!(result, status("submitted"));
        assert_eq!(cx.posts().len(), 1);
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        cx.lane.close(&r).await;
    });

    // A password manager's menu opens in the field the page focuses, and again when the re-attach gives the
    // page its focus back: both reads before the provider is asked are cut.
    case!("a menu cuts both reads of the page: it is read once more, and filled once", async {
        cx.fx.reset();
        let r = cx.open("one").await;
        r.cut_again_at(&cx.fx.url("one"));
        r.cut().await;
        assert_eq!(cx.sign(&r).await, status("submitted"));
        assert_eq!(cx.requests().len(), 1, "the provider was asked twice");
        assert_eq!(cx.posts().len(), 1);
        assert!(cx.posted(0, "pass", PASSWORD), "the value was not posted");
        cx.lane.close(&r).await;
    });

    // Must not fire: what was read before the cut is never used for what the tab shows after it.
    case!("the tab shows another site after the cut: only that site is asked about", async {
        cx.fx.reset();
        let r = cx.open("one").await;
        r.cut_again_at(&cx.fx.url("userstep").replace("127.0.0.1", "localhost"));
        r.cut().await;
        assert_eq!(cx.sign(&r).await, status("next-step"));
        let asked = cx.requests();
        assert_eq!(asked.len(), 1, "the provider was asked twice");
        assert_eq!(asked[0]["want"], json!(["username"]));
        let urls = asked[0]["urls"].as_array().unwrap();
        assert!(urls.iter().all(|u| u.as_str().unwrap().contains("//localhost")), "{urls:?}");
        assert!(cx.posts().iter().all(|p| p.form("pass").is_none()), "a password was posted");
        cx.lane.close(&r).await;
    });

    case!("a read that fails after the landing page was read: the landing page stands", async {
        cx.fx.reset();
        let r = cx.open("landsthendetaches").await;
        let result = cx
            .sign_with_hook(&r, || async {
                r.fail_recover(true);
                r.detach().await;
            })
            .await;
        assert_eq!(result, status("submitted"));
        r.fail_recover(false);
        r.recover().await.unwrap();
        cx.lane.close(&r).await;
    });

    for (answer, want) in [
        (json!({"status": "none"}), json!({"status": "none"})),
        (
            json!({"status": "ambiguous", "count": 3, "extra": "dropped"}),
            json!({"status": "ambiguous", "count": 3}),
        ),
        (json!({"status": "refused", "why": "stack trace"}), json!({"status": "refused"})),
        (json!({"status": "ask-first"}), json!({"status": "ask-first"})),
        (json!({"status": "locked"}), json!({"status": "locked"})),
        (json!({"status": "provider-failed"}), json!({"status": "provider-failed"})),
        (json!({"status": "busy"}), json!({"status": "busy"})),
        (
            json!({"status": "wall", "reason": "code-not-saved"}),
            json!({"status": "wall", "reason": "code-not-saved"}),
        ),
        (
            json!({"status": "wall", "reason": "free text from a provider"}),
            json!({"status": "wall", "reason": "no-clear-submit"}),
        ),
        (json!({"status": "made-up-status"}), json!({"status": "provider-failed"})),
        (json!("not json"), json!({"status": "provider-failed"})),
    ] {
        case!(format!("provider answer {answer} reaches the agent as literal labels"), async {
            cx.fx.reset();
            cx.control(&json!({"answer": answer}));
            let r = cx.open("one").await;
            assert_eq!(cx.sign(&r).await, want);
            assert_eq!(cx.posts().len(), 0);
            cx.lane.close(&r).await;
        });
    }

    case!("a seal whose digest differs is refused, and fills nothing", async {
        cx.fx.reset();
        cx.control(&json!({"badDigest": true}));
        let r = cx.open("one").await;
        assert_eq!(cx.sign(&r).await, status("refused"));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    case!("a provider's stderr goes nowhere", async {
        cx.fx.reset();
        cx.control(&json!({"noise": format!("PROVIDER-NOISE {PASSWORD}")}));
        let r = cx.open("one").await;
        assert_eq!(cx.sign(&r).await, status("submitted"));
        cx.lane.close(&r).await;
    });

    case!(
        "a replaced page that holds still ends the settle early; a form it brings in later is read",
        async {
            cx.fx.reset();
            cx.control(&json!({}));
            let long =
                cx.lane.with(Some(cx.fx.provider()), Lane::test_options().with_times(|t| t.settle_ms = 9000));
            // The full settle would take 9 s; the early end takes about 3 s here, and under 6 s on a
            // loaded machine (4.5 s was seen while the whole workspace's tests ran).
            let r = cx.open("one").await;
            let began = Instant::now();
            assert_eq!(cx.sign_on(&long, &r, json!({})).await, status("submitted"));
            assert!(
                began.elapsed() < Duration::from_millis(6000),
                "waited out the settle: {:?}",
                began.elapsed()
            );
            cx.lane.close(&r).await;
            // The code form comes 700 ms after the load, inside the 1.5 s the page must hold still.
            let r = cx.open("passlate").await;
            assert_eq!(cx.sign_on(&long, &r, json!({})).await, status("next-step"));
            cx.lane.close(&r).await;
        }
    );

    case!("no provider installed says so, and other tools still work", async {
        let bare = cx.lane.with(None, Lane::test_options());
        let r = cx.open("one").await;
        assert_eq!(cx.sign_on(&bare, &r, json!({})).await, status("no-provider"));
        let as_dyn: Arc<dyn phantab::signin::SignInRecord> = cx.lane.get(&r.id).unwrap();
        assert!(check_call(&as_dyn).is_ok());
        assert_eq!(r.eval_main("()=>document.title").await, json!("Sign in"));
        cx.lane.close(&r).await;
    });

    case!("the fill deadline: past it nothing goes out", async {
        cx.fx.reset();
        cx.control(&json!({"delayMs": 4000}));
        let short =
            cx.lane.with(Some(cx.fx.provider()), Lane::test_options().with_times(|t| t.fill_by_ms = 1500));
        let r = cx.open("one").await;
        let began = Instant::now();
        assert_eq!(cx.sign_on(&short, &r, json!({})).await, status("busy"));
        assert!(began.elapsed() < Duration::from_millis(4000));
        assert_eq!(cx.posts().len(), 0);
        cx.lane.close(&r).await;
    });

    case!(
        "during a slow provider another agent answers, this page is held, and an owner takeover stops the fill",
        async {
            cx.fx.reset();
            cx.control(&json!({"delayMs": 2500}));
            let r = cx.open("one").await;
            let other = cx.lane.open("b", &cx.fx.url("blank")).await;
            let side = async {
                tokio::time::sleep(Duration::from_millis(800)).await;
                let began = Instant::now();
                let title = cx.lane.serializer_run_title(&other).await;
                assert_eq!(title, json!("Plain"));
                assert!(
                    began.elapsed() < Duration::from_millis(2000),
                    "another agent's call waited for the provider"
                );
                let held: Arc<dyn phantab::signin::SignInRecord> = cx.lane.get(&r.id).unwrap();
                for _ in ["snapshot", "screenshot", "act", "show"] {
                    let e = check_call(&held).unwrap_err();
                    assert!(e.0.contains("sign-in is running"), "{}", e.0);
                }
                let again = cx.lane.sign("a", &r.id, &json!({})).await.unwrap();
                cx.seen.note(&again);
                assert_eq!(again, status("busy"), "one sign-in at a time on a page");
                r.set_paused(true);
            };
            let none = json!({});
            let (result, ()) = tokio::join!(cx.lane.sign("a", &r.id, &none), side);
            let result = result.unwrap();
            cx.seen.note(&result);
            assert_eq!(result, status("owner-has-page"));
            assert_eq!(cx.posts().len(), 0);
            r.set_paused(false);
            cx.lane.close(&r).await;
            cx.lane.close(&other).await;
        }
    );

    case!("a blank that cannot be confirmed holds the page until a later blank confirms", async {
        cx.fx.reset();
        let r = cx.open("one").await;
        r.set_phase(Some(Phase::Unblanked));
        let result = cx.lane.sign("a", &r.id, &json!({})).await.unwrap();
        cx.seen.note(&result);
        assert_eq!(result, status_reason("failed", "blank-unconfirmed"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(r.phase(), None);
        let held: Arc<dyn phantab::signin::SignInRecord> = cx.lane.get(&r.id).unwrap();
        assert!(check_call(&held).is_ok());
        r.set_phase(Some(Phase::Unblanked));
        let e = check_call(&held).unwrap_err();
        assert!(e.0.contains("could not confirm"), "{}", e.0);
        tokio::time::sleep(Duration::from_millis(500)).await;
        cx.lane.close(&r).await;
    });

    case!("owner-has-page before anything starts", async {
        let r = cx.open("one").await;
        r.set_paused(true);
        assert_eq!(cx.sign(&r).await, status("owner-has-page"));
        r.set_paused(false);
        cx.lane.close(&r).await;
    });

    case!("an unknown page, or another session's, is an error that names no value", async {
        let r = cx.open("one").await;
        for (client, id) in [("a", json!("no-such-page")), ("b", json!(r.id)), ("a", json!(5))] {
            let e = phantab::signin::sign_in(&cx.lane, client, &json!({"pageId": id})).await.unwrap_err();
            assert_eq!(e.0, "Unknown page or page belongs to another agent session.");
            cx.seen.results.lock().unwrap().push(e.0);
        }
        cx.lane.close(&r).await;
    });

    case!(
        "no leak: every status was reached, and no value is in a result, an error or the runtime folder",
        async {
            if only.is_some() {
                return;
            }
            let seen: Vec<String> = cx.seen.statuses.lock().unwrap().iter().cloned().collect();
            let mut all: Vec<String> = ALL_STATUSES.iter().map(|s| (*s).to_owned()).collect();
            all.sort();
            assert_eq!(seen, all);
            // Each case's reset removes the guard file and the provider log, so leave both behind: a send,
            // then an echo, which goes on.
            assert_eq!(cx.once("one").await, status("submitted"));
            let r = cx.open("echo").await;
            let signed = cx.sign(&r).await;
            cx.echoed(&r, &signed).await;
            cx.lane.close(&r).await;
            let forms = [fixture_leak_forms(), passkey_leak_forms()].concat();
            let results = cx.seen.results.lock().unwrap().join("\n");
            assert!(find_leak(&results, &forms).is_none(), "tool results hold a value");
            let mut searched = 0;
            for entry in walk(cx.fx.runtime.path()) {
                // This test's own instructions to the fake provider.
                if entry.file_name().is_some_and(|n| n == "provider.json") {
                    continue;
                }
                let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap_or_default()).into_owned();
                searched += 1;
                assert!(find_leak(&text, &forms).is_none(), "{} holds a value", entry.display());
            }
            assert!(searched >= 2, "searched {searched} files");
        }
    );

    cx.lane.close_all().await;
    let _ = cx.lane.browser.close().await;
    assert!(failed.is_empty(), "failed cases: {failed:#?}");
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}
