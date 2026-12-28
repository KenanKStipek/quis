//! A stored set of guardrails says what is off (`signals_off` of a policy document): that is found and left alone, and
//! everything else stays on, known when the set was saved or not.

use gate_core::{process_with_policy, Action, Policy, PolicyDoc, Signal, SignalCategory};
use serde_json::{json, Value};

fn compiled(doc: Value) -> Policy {
    let mut doc = doc;
    doc["policy"] = json!("own");
    PolicyDoc::from_value(doc).unwrap().into_policy("1").unwrap()
}

/// Balanced as the console has it (`PRESETS.balanced`), and what it adds.
fn balanced(more: Value) -> Value {
    let mut doc = json!({
        "default_action": "allow",
        "thresholds": [{ "min_score": 0.85, "action": "reject" }, { "min_score": 0.55, "action": "redact" }, { "min_score": 0.25, "action": "censor" }],
        "category_overrides": { "sensitive": "obfuscate" }
    });
    doc.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    doc
}

fn output(text: &str, policy: &Policy) -> String {
    process_with_policy(text, policy).output_prompt.unwrap()
}

fn action(policy: &Policy, name: &str, risk: f32) -> Action {
    policy.action_for(risk, &Signal { category: SignalCategory::Pattern, name: name.into(), span: None, score: 0.0 })
}

/// Obvious fakes in the shapes of four providers.
const GROQ: &str = "gsk_CANARYcanary0123456789CANARYcanary0123456789CANARYab";
const NVIDIA: &str = "nvapi-CANARYcanary0123456789CANARYcanary0123456789CANARYcanary01";
const GOOGLE: &str = "GOCSPX-CANARYcanary0123456789abcd";
const GITHUB: &str = "ghp_CANARYcanary0123456789CANARYcanary01";

#[test]
fn passwords_off_leaves_the_password_alone_and_masks_every_provider() {
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.secret.password"] })));
    assert_eq!(output("The password is Winter-2026!, thanks", &policy), "The password is Winter-2026!, thanks");
    for key in [GROQ, NVIDIA, GOOGLE, GITHUB] {
        assert_eq!(output(&format!("Use {key} for it"), &policy), "Use SECRET_1 for it");
        // Beside the word that is off, too.
        assert!(!output(&format!("password: {key}"), &policy).contains(key), "{key}");
    }
    assert_eq!(output("Mail jane@example.com", &policy), "Mail EMAIL_1");
}

#[test]
fn a_kind_of_pii_that_is_off_never_takes_a_password_along() {
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.email", "sensitive.phone"] })));
    assert_eq!(output("Mail jane@example.com", &policy), "Mail jane@example.com");
    assert_eq!(output("password: Winter@2026.com", &policy), "password: SECRET_1");
    assert_eq!(output("password: 415-555-0123", &policy), "password: SECRET_1");
    // Passwords off too: then both of its names are.
    let off = |names: &[&str]| compiled(balanced(json!({ "signals_off": names })));
    assert_eq!(output("password: Winter@2026.com", &off(&["sensitive.email", "sensitive.secret.password"])), "password: Winter@2026.com");
    assert_eq!(output("password: Winter@2026.com", &off(&["sensitive.secret.password"])), "password: EMAIL_1");
    // An address that also looks like a random secret: turning addresses off says nothing about secrets.
    let random = "xK7qWm4Zt9RbYc3hLn8PvD@example.com";
    assert_eq!(output(&format!("API_TOKEN={random}"), &off(&["sensitive.email"])), "API_TOKEN=SECRET_1");
}

const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJDQU5BUlkxMjM0NTYifQ.CANARYcanary0123456789CANARYcanary01234";
const RANDOM: &str = "xK7qWm4Zt9RbYc3hLn8PvD";
const MISTRAL: &str = "xK7qWm4Zt9RbYc3hLn8PvDs6GfJk5TzX";
const AZURE: &str = "xK7qWm4Zt9RbYc3hLn8PvDs6GfJk5TzXxK7qWm4Zt9R=";
const HEX: &str = "077bf3bbc59b7a9a07d4f15bab6f8d36";
const OPENAI: &str = "sk-proj-CANARYcanary0123456789CANARY";

/// The two names that say no more than that something looks like a secret.
const GENERAL: [&str; 2] = ["assignment", "api_key"];

/// Each switch lets out exactly what it names, and nothing else. A row is a text, the value in it, and what it is, by name;
/// every choice of them is turned off in turn. It goes out when all that it is exactly is off. That it looks random too
/// ([`GENERAL`]) holds it only where nobody knows what it is.
#[test]
fn a_value_goes_out_when_all_that_it_is_exactly_is_off() {
    for (text, value, names) in [
        ("password: {}", RANDOM, &["password", "assignment"][..]),
        ("DB_PASSWORD={}", RANDOM, &["password", "assignment"]),
        ("DB_PASSWORD={}.", RANDOM, &["password", "assignment"]),
        (r#"{"user": "jane", "password": "{}"}"#, RANDOM, &["password", "assignment"]),
        // As long as a digest: the rules for passwords leave it to the one for assignments.
        (r#"{"password": "{}"}"#, "ae6ba03e5720ff70b843693bee72708da6bf5e0e", &["password", "assignment"]),
        // In a string of JSON that says JSON, and behind an escape.
        (r#"{"body": "{\"password\": \"{}\"}"}"#, RANDOM, &["password", "assignment"]),
        (r#"{"log": "a\npassword: {}\nb"}"#, RANDOM, &["password", "assignment"]),
        (r#"{"log": "a\nOPENAI_API_KEY={}\nb"}"#, OPENAI, &["openai_key", "api_key", "assignment"]),
        // A word character that nobody sees in front of it.
        ("password:\u{200B}{}", RANDOM, &["password", "assignment"]),
        ("\"?\\tpassword: {}\u{200B}name,username,password\\nCRM,jane,x\\n\"", "vT77S4XQuzkWZi3k", &["password", "assignment"]),
        ("a\u{200B}OPENAI_API_KEY={}", OPENAI, &["openai_key", "api_key", "assignment"]),
        // Nobody knows what these are.
        ("API_KEY={}", RANDOM, &["api_key", "assignment"]),
        ("api_key: \"{}\"", RANDOM, &["api_key", "assignment"]),
        // A provider's key.
        ("OPENAI_API_KEY={}", OPENAI, &["openai_key", "api_key", "assignment"]),
        ("OPENAI_API_KEY={}, thanks.", OPENAI, &["openai_key", "api_key", "assignment"]),
        ("Here is the key: OPENAI_API_KEY={}", OPENAI, &["openai_key", "api_key", "assignment"]),
        ("GROQ_API_KEY={}", GROQ, &["groq_key", "api_key", "assignment"]),
        ("my Groq API key is {}", GROQ, &["groq_key", "api_key"]),
        ("my Groq API key is {}.", GROQ, &["groq_key", "api_key"]),
        ("MISTRAL_API_KEY={}", MISTRAL, &["mistral_key", "api_key", "assignment"]),
        // Its own name says whose it is, also in the words right before or behind it.
        ("const c = new Mistral({ apiKey: \"{}\" });", MISTRAL, &["mistral_key", "api_key", "assignment"]),
        ("my Mistral API key is {}", MISTRAL, &["mistral_key", "api_key"]),
        ("the API key for Mistral is {}", MISTRAL, &["mistral_key", "api_key"]),
        ("Secret access key: {}", "xK7qWm4Zt9RbYc3hLn8PvDs6GfJk5TzXaB2cD9eF", &["aws_secret_access_key", "api_key"]),
        ("{} is my Mistral API key", MISTRAL, &["mistral_key", "api_key"]),
        ("name,mistral_api_key\nCI,{}\n", MISTRAL, &["mistral_key", "api_key"]),
        // Azure's have many shapes: its name says it.
        ("Hi, my Azure API key is {}", AZURE, &["azure_key", "api_key"]),
        ("my Azure OpenAI API key is {}", RANDOM, &["azure_key", "api_key"]),
        ("the API key for Azure is {}", AZURE, &["azure_key", "api_key"]),
        ("azure-api-key: {}", AZURE, &["azure_key", "api_key", "assignment"]),
        ("AZURE_API_KEY={}", AZURE, &["azure_key", "api_key", "assignment"]),
        (r#"{"azure_api_key": "{}", "region": "eu"}"#, AZURE, &["azure_key", "api_key", "assignment"]),
        ("GITHUB_TOKEN={}.", GITHUB, &["github_token", "api_key", "assignment"]),
        // Two exact names, or three: each holds it by itself.
        ("curl -H \"Authorization: Bearer {}\" https://api.mistral.ai/v1", RANDOM, &["bearer_token", "api_key"]),
        ("headers = {'Authorization': 'Bearer {}'}", RANDOM, &["bearer_token", "api_key"]),
        ("jdbc:postgresql://db/app?user=jane&password={}", RANDOM, &["connection_string", "password", "assignment"]),
        ("url=\"postgresql://db/app?user=jane&password={}\"", "Winter-2026!", &["connection_string", "password"]),
        ("jdbc:postgresql://db/app?user=jane&password={}", GITHUB, &["connection_string", "password", "github_token", "assignment"]),
        ("https://example.com/login?user=jane&password={}", RANDOM, &["password", "assignment"]),
        ("password: {}", GITHUB, &["github_token", "password", "assignment"]),
        ("password: {}", JWT, &["jwt", "password", "assignment"]),
        ("Authorization: Bearer {}", JWT, &["jwt", "bearer_token", "api_key"]),
        ("Authorization: Bearer {}", RANDOM, &["bearer_token", "api_key"]),
        ("curl -H 'Authorization: Bearer {}' https://api.mistral.ai", OPENAI, &["openai_key", "bearer_token", "api_key"]),
    ] {
        let prompt = text.replace("{}", value);
        for choice in 0..1u32 << names.len() {
            let off: Vec<&str> = names.iter().enumerate().filter(|(i, _)| choice >> i & 1 == 1).map(|(_, name)| *name).collect();
            let left = |general: bool| names.iter().filter(|name| GENERAL.contains(name) == general && !off.contains(name)).count();
            let exact = names.iter().any(|name| !GENERAL.contains(name));
            let expected = if exact { left(false) == 0 } else { left(true) == 0 };
            let full: Vec<String> = off.iter().map(|name| format!("sensitive.secret.{name}")).collect();
            // By the document's list, and by an override of the very name beside a list of what is on.
            let mut rules = json!({ "sensitive.email": "obfuscate" });
            for name in names {
                rules[format!("sensitive.secret.{name}")] = json!(if off.contains(name) { "allow" } else { "obfuscate" });
            }
            for (how, doc) in [("signals_off", balanced(json!({ "signals_off": full }))), ("overrides", json!({ "category_overrides": rules }))] {
                assert_eq!(output(&prompt, &compiled(doc)).contains(value), expected, "{how}, off: {off:?}: {prompt:?}");
            }
        }
    }
}

/// Whose a key is that somebody is only named near, nobody knows: with that provider on it is held as theirs, and with it
/// off the general names go on holding it. A row is a text, the value in it, the provider near it, and what else it is.
#[test]
fn a_provider_near_a_key_holds_it_and_lets_nothing_out() {
    const AWS: &str = "xK7qWm4Zt9RbYc3hLn8PvDs6GfJk5TzXaB2cD9eF";
    for (text, value, near, others) in [
        // Above it.
        ("mistral:\n  region: eu\n  token: {}\n", MISTRAL, "mistral_key", &["api_key", "assignment"][..]),
        ("# mistral:\n  token: {}\n", MISTRAL, "mistral_key", &["api_key", "assignment"]),
        ("const c = new Mistral({\n  apiKey: \"{}\",\n});", MISTRAL, "mistral_key", &["api_key", "assignment"]),
        ("Datadog, Slack and billing:\n  token: {}", HEX, "datadog_key", &["api_key", "assignment"]),
        ("We moved away from Azure. New settings:\n  API_KEY={}", RANDOM, "azure_key", &["api_key", "assignment"]),
        ("AKIAIOSFODNN7EXAMPLE\nBILLING_SECRET={}", AWS, "aws_secret_access_key", &["api_key", "assignment"]),
        // On its line.
        ("Mistral is down so our own API key is {}", MISTRAL, "mistral_key", &["api_key"]),
        ("Mistral and our API key: {}", MISTRAL, "mistral_key", &["api_key"]),
        ("Azure is down. API key: {}", RANDOM, "azure_key", &["api_key"]),
        ("Compare with Azure, API key {}", RANDOM, "azure_key", &["api_key"]),
        ("Not Azure but our own API key is {}", RANDOM, "azure_key", &["api_key"]),
        ("a non-Azure API key: {}", RANDOM, "azure_key", &["api_key"]),
        ("AzureAD group: API key {}", RANDOM, "azure_key", &["api_key"]),
        ("the API key for Azure or some other is {}", RANDOM, "azure_key", &["api_key"]),
        ("AZURE_REGION=eu API_KEY={}", RANDOM, "azure_key", &["api_key", "assignment"]),
        // Where it is sent to.
        ("curl -H \"Authorization: Bearer {}\" https://api.datadoghq.com/v1", HEX, "datadog_key", &["bearer_token", "api_key"]),
        ("curl https://api.datadoghq.com/v1 \\\n  -H 'Authorization: Bearer {}'", HEX, "datadog_key", &["bearer_token", "api_key"]),
        ("Authorization: SSWS {}\nsee https://docs.mistral.ai", MISTRAL, "mistral_key", &["api_key"]),
    ] {
        let prompt = text.replace("{}", value);
        let out = |off: &[&str]| {
            let off: Vec<String> = off.iter().map(|name| format!("sensitive.secret.{name}")).collect();
            output(&prompt, &compiled(balanced(json!({ "signals_off": off })))).contains(value)
        };
        assert!(!out(&[]) && !out(&[near]) && !out(others), "{prompt:?}: {} {} {}", out(&[]), out(&[near]), out(others));
        let all: Vec<&str> = others.iter().copied().chain([near]).collect();
        assert!(out(&all), "{prompt:?}");
    }
    // Two are named, and one of them in its own name.
    let text = format!("DATADOG_SITE=eu MISTRAL_API_KEY={HEX}");
    for (off, expected) in [(&["datadog_key"][..], false), (&["mistral_key", "datadog_key"], true), (&["datadog_key", "api_key", "assignment"], false)] {
        let off: Vec<String> = off.iter().map(|name| format!("sensitive.secret.{name}")).collect();
        assert_eq!(output(&text, &compiled(balanced(json!({ "signals_off": off })))).contains(HEX), expected, "{off:?}");
    }
}

/// A password's label may stand over a line or a list: what is set there under a name of its own isn't the password.
#[test]
fn what_has_a_name_of_its_own_is_not_the_password_that_is_off() {
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.secret.password"] })));
    for text in [
        "# password\nTOKEN={}", "Password\n\nAPI_KEY={}", "passwords: Sommer2026!, API_KEY={}", "password=SECRET_KEY={}", "password:API_KEY={}", "PASSWORD=\"API_KEY={}\"",
        "passwords:\n- API_KEY={}", "passwords:\n- hunter2\n- API_KEY={}", "passwords:\n  - API_KEY: {}", "Passwords:\n1. TOKEN={}\n", "password={\"token\":\"{}\"}", "password={'token':'{}'}",
        "{\"password\":\"API_KEY={}\"}", "{\"log\":\"{\\\"password\\\":\\\"API_KEY={}\\\"}\"}", "{\"password\":{\"token\":\"{}\"}}", "| password |\n|---|\n| API_KEY={} |", "name,password\njane,API_KEY={}\n",
        "password => token=>{}", "password=token%3D{}", "https://x.example/?password=&token={}", "password:\n\nSECRET_KEY={}\n",
    ] {
        let prompt = text.replace("{}", RANDOM);
        assert!(!output(&prompt, &policy).contains(RANDOM), "{prompt:?}: {}", output(&prompt, &policy));
    }
}

/// A set that masks secrets and says nothing of personal data, or lets it go by a rule: a password in the shape of an email
/// address or a phone number is a secret all the same.
#[test]
fn a_password_that_looks_like_personal_data_is_a_password_in_any_set() {
    for rules in [
        json!({ "sensitive.secret": "obfuscate" }),
        json!({ "sensitive.secret": "obfuscate", "sensitive.email": "allow", "sensitive.phone": "allow" }),
        json!({ "sensitive": "allow", "sensitive.secret.password": "obfuscate" }),
    ] {
        let policy = compiled(json!({ "category_overrides": rules }));
        assert_eq!(output("password: Winter@2026.com", &policy), "password: SECRET_1", "{rules}");
        assert_eq!(output("my password is 415-555-0123", &policy), "my password is SECRET_1", "{rules}");
        assert_eq!(output("mail jane@example.com or 415-555-0123", &policy), "mail jane@example.com or 415-555-0123", "{rules}");
    }
}

/// Off is what a set names, not what it doesn't mention: a set from before the engine knew a provider holds its keys by
/// the general names, whichever way it lets the others go.
#[test]
fn what_a_set_never_heard_of_is_not_off() {
    let text = format!("GROQ_API_KEY={GROQ}");
    for rules in [
        json!({ "sensitive.secret.assignment": "obfuscate" }),
        json!({ "sensitive": "allow", "sensitive.secret.assignment": "obfuscate" }),
        json!({ "sensitive.secret": "allow", "sensitive.secret.api_key": "obfuscate", "sensitive.secret.openai_key": "allow" }),
    ] {
        assert_eq!(output(&text, &compiled(json!({ "category_overrides": rules }))), "GROQ_API_KEY=SECRET_1", "{rules}");
        // Something else is off by name: that turns the family's rule into no list of names.
        let doc = json!({ "category_overrides": rules, "signals_off": ["sensitive.secret.github_token"] });
        assert_eq!(output(&text, &compiled(doc)), "GROQ_API_KEY=SECRET_1", "{rules}");
        let named = json!({ "category_overrides": rules, "signals_off": ["sensitive.secret.groq_key"] });
        assert_eq!(output(&text, &compiled(named)), text, "{rules}");
        // One of its two exact names is off by name, and of the other nothing is said: it goes out.
        let password = json!({ "category_overrides": rules, "signals_off": ["sensitive.secret.password"] });
        assert_eq!(output(&format!("password: {GROQ}"), &compiled(password)), format!("password: {GROQ}"), "{rules}");
    }
}

/// Where the general find reads more than the exact one, it says more: all of it stays masked.
#[test]
fn a_general_find_that_covers_more_stays() {
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.secret.aws_access_key_id"] })));
    assert_eq!(output("AWS_KEY_TOKEN=AKIAIOSFODNN7CANARY1", &policy), "AWS_KEY_TOKEN=AKIAIOSFODNN7CANARY1");
    assert_eq!(output("CLIENT_SECRET=xK7qWm4Zt9RbYc3hLn8PvD=AKIAIOSFODNN7CANARY1", &policy), "CLIENT_SECRET=SECRET_1");
    assert_eq!(output("CLIENT_SECRET=xK7qWm4Zt9RbYc3hLn8PvDs6GfJk5TzXSUPABASE_SECRET_KEY=AKIAIOSFODNN7CANARY1", &policy), "CLIENT_SECRET=SECRET_1");
    assert_eq!(output("CLIENT_SECRET=AKIAIOSFODNN7CANARY1/xK7qWm4Zt9RbYc3hLn8PvD", &policy), "CLIENT_SECRET=SECRET_1");
}

/// A password of several words may go on over what isn't its own: a key in it is another value.
#[test]
fn a_password_that_is_off_takes_no_key_behind_it_along() {
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.secret.password"] })));
    let key = "xK7qWm4Zt9RbYc3hLn8PvDs6GfJk5TzXaB2cD9eF";
    for between in ["\u{200B}", " ", ", ", "; "] {
        assert!(!output(&format!("DB_PASSWORD=4711{between}my API key is {key}"), &policy).contains(key), "{between:?}");
    }
}

/// A key that had another provider's name before the engine knew its own: a rule for that name goes on acting on it where
/// it is the stricter one, until its own is off.
#[test]
fn a_renamed_kind_answers_to_its_old_name_too() {
    let key = "sk-or-v1-CANARYcanary0123456789CANARYcanary0123456789";
    let text = format!("key {key}");
    let with = |rules: Value, off: Value| output(&text, &compiled(json!({ "category_overrides": rules, "signals_off": off })));
    let (old, new) = ("sensitive.secret.openai_key", "sensitive.secret.openrouter_key");
    assert_eq!(with(json!({ old: "obfuscate" }), json!([])), "key SECRET_1");
    assert_eq!(with(json!({ "sensitive": "allow", old: "obfuscate" }), json!([])), "key SECRET_1");
    assert_eq!(with(json!({ "sensitive": "obfuscate", old: "redact" }), json!([])), "key ");
    assert_eq!(with(json!({ "sensitive": "obfuscate" }), json!([old])), "key SECRET_1");
    assert_eq!(with(json!({ "sensitive": "obfuscate" }), json!([new])), text);
    assert_eq!(with(json!({ "sensitive": "obfuscate" }), json!([])), "key SECRET_1");
    let plain = process_with_policy(&text, &compiled(balanced(json!({}))));
    assert_eq!(plain.signals.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), [new]);
    let old_off = process_with_policy(&text, &compiled(balanced(json!({ "signals_off": [old] }))));
    assert_eq!(old_off.signals.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), [new]);
}

/// The same between two actions: the stricter one of all its names holds.
#[test]
fn a_value_with_several_names_gets_the_strictest_of_their_actions() {
    let with = |rules: Value| compiled(json!({ "category_overrides": rules }));
    let (password, assignment) = ("sensitive.secret.password", "sensitive.secret.assignment");
    let text = format!("password: {RANDOM}");
    let text = text.as_str();
    for (strict, mild) in [(password, assignment), (assignment, password)] {
        let blocked = process_with_policy(text, &with(json!({ "sensitive": "obfuscate", strict: "reject" })));
        assert_eq!(blocked.action, Action::Reject, "{strict}");
        let cut = process_with_policy(text, &with(json!({ "sensitive.secret": "censor", strict: "redact" })));
        assert_eq!((cut.action, cut.output_prompt.as_deref()), (Action::Redact, Some("password: ")), "{strict}");
        let named = process_with_policy(text, &with(json!({ strict: "obfuscate", mild: "censor" })));
        assert_eq!(named.output_prompt.as_deref(), Some("password: SECRET_1"), "{strict}");
        // Only reported, but for one of its names.
        let one = process_with_policy(text, &with(json!({ strict: "obfuscate" })));
        assert_eq!(one.output_prompt.as_deref(), Some("password: SECRET_1"), "{strict}");
    }
}

/// What is off neither names nor stretches what is on beside it.
#[test]
fn what_is_off_beside_it_changes_nothing_for_what_is_on() {
    let mut policy = compiled(balanced(json!({ "signals_off": ["sensitive.custom_term"] })));
    policy.custom_terms = vec![gate_core::CustomTerm { value: "jane@example.com Falcon".into(), category: "CODENAME".into() }];
    assert_eq!(output("Mail jane@example.com Falcon today", &policy), "Mail EMAIL_1 Falcon today");
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.secret.connection_string"] })));
    assert_eq!(output("postgres://jane:Winter-2026x@db.example.com/shop", &policy), "postgres://jane:Winter-2026x@db.example.com/shop");
    // A name that is also an own word, or stands in one, or where a password does.
    let mut policy = compiled(balanced(json!({ "signals": { "names": "on" }, "signals_off": ["sensitive.custom_term"] })));
    policy.custom_terms = vec![gate_core::CustomTerm { value: "Jennifer Miller".into(), category: "CLIENT".into() }];
    assert_eq!(output("Please ask Jennifer Miller about it.", &policy), "Please ask PERSON_1 PERSON_2 about it.");
    policy.custom_terms[0].value = "Miller".into();
    assert_eq!(output("My name is Jennifer Miller.", &policy), "My name is PERSON_1 PERSON_2.");
    assert_eq!(output(r#"{"password": "Jennifer Miller"}"#, &policy), r#"{"password": "PERSON_1 PERSON_2"}"#);
    // An address that is off stays whole all the same: it is no name.
    let policy = compiled(balanced(json!({ "signals": { "names": "on" }, "signals_off": ["sensitive.email"] })));
    assert_eq!(output("Mail <Jennifer.Miller@example.com>", &policy), "Mail <Jennifer.Miller@example.com>");
}

/// Beside the documents people save: what is off by name against what the same document does without it, over every
/// signal there is, a rule pack's and a search's that gave up among them, at every score.
#[test]
fn only_what_is_named_is_off() {
    const ACTIONS: [&str; 5] = ["allow", "censor", "obfuscate", "redact", "reject"];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut pick = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % n
    };
    let signals: Vec<&str> = gate_core::SIGNALS.iter().copied().chain(["pattern.ward.r1", "statistical.ward.r1", "pattern.ward.saturated"]).collect();
    let mut keys = vec!["sensitive", "sensitive.secret", "pattern", "structural", "statistical", "pattern.ward", "sensitive.secret.no_such", "free text"];
    keys.extend(signals.iter().filter(|_| pick(4) == 0));
    let (mut left_alone, mut kept) = (0, 0);
    for _ in 0..1500 {
        let mut doc = json!({ "default_action": ACTIONS[pick(5)], "thresholds": [{ "min_score": 0.3, "action": ACTIONS[pick(5)] }], "category_overrides": {}, "critical_signals": {} });
        for (rules, most) in [("category_overrides", 5), ("critical_signals", 3)] {
            for _ in 0..pick(most) {
                let key = if pick(2) == 0 { keys[pick(6)] } else { keys[pick(keys.len())] };
                doc[rules][key] = json!(ACTIONS[pick(5)]);
            }
        }
        let without = compiled(doc.clone());
        let off: Vec<&str> = (0..1 + pick(4)).map(|_| signals[pick(signals.len())]).chain(["sensitive.secret.gone_since"]).collect();
        doc["signals_off"] = json!(off);
        let with = compiled(doc.clone());
        for name in &signals {
            let own = ["critical_signals", "category_overrides"].iter().any(|rules| doc[rules].get(name).is_some_and(|action| action != "allow"));
            let can = !name.ends_with(".saturated") && !name.contains(".ward");
            for risk in [0.0, 0.5] {
                let was = action(&without, name, risk);
                let expected = if off.contains(name) && can && !own { Action::Allow } else { was };
                assert_eq!(action(&with, name, risk), expected, "{name} at {risk}: {doc}");
                left_alone += usize::from(expected != was);
                kept += usize::from(off.contains(name) && own);
            }
        }
    }
    assert!(left_alone > 1000 && kept > 10, "{left_alone} {kept}");
}

#[test]
fn a_document_without_it_compiles_as_it_did() {
    let doc = balanced(json!({ "critical_signals": { "pattern": "reject" } }));
    let policy = compiled(doc.clone());
    assert_eq!(policy.category_overrides, [("sensitive".to_string(), Action::Obfuscate)]);
    assert_eq!(policy.critical_signals, [("pattern".to_string(), Action::Reject)]);
    assert!(policy.signals_off.is_empty());
    let empty = compiled(balanced(json!({ "critical_signals": { "pattern": "reject" }, "signals_off": [] })));
    assert_eq!((empty.category_overrides, empty.critical_signals), (policy.category_overrides, policy.critical_signals));
}

/// A name that isn't one of the engine's is told where a document is saved, and does no harm where one is loaded.
#[test]
fn an_unknown_name_is_refused_at_saving_and_harmless_after() {
    let of = |off: Value| PolicyDoc::from_value(json!({ "policy": "p", "category_overrides": { "sensitive": "obfuscate" }, "signals_off": off })).unwrap();
    let refusal = |off: Value| of(off).check_signals_off().unwrap_err().to_string();
    assert_eq!(refusal(json!(["sensitive.email", "sensitive.secret.passwort"])), "signals_off[1] is not the exact name of a signal that can be off");
    // It never repeats what was written, and a family isn't a signal.
    assert_eq!(refusal(json!(["sensitive.secret"])), "signals_off[0] is not the exact name of a signal that can be off");
    assert!(of(json!(["sensitive.email", "sensitive.secret.password"])).check_signals_off().is_ok());

    let stored = of(json!(["sensitive.secret.gone_since", "sensitive.secret", "sensitive", "sensitive.term.saturated"])).into_policy("1").unwrap();
    assert_eq!(stored.category_overrides, [("sensitive".to_string(), Action::Obfuscate)]);
    assert!(stored.signals_off.is_empty());
}

/// Off, and with an action of its own: nobody can tell what is meant. It is refused, and on in what is stored all the same.
#[test]
fn a_name_that_has_an_action_too_is_on() {
    for rules in ["category_overrides", "critical_signals"] {
        for name in ["sensitive.secret.password", "sensitive.email"] {
            let doc = PolicyDoc::from_value(json!({ "policy": "p", rules: { name: "reject" }, "signals_off": [name] })).unwrap();
            assert_eq!(doc.check_signals_off().unwrap_err().to_string(), "signals_off[0] also has an action of its own in category_overrides or critical_signals");
            assert_eq!(action(&doc.into_policy("1").unwrap(), name, 0.0), Action::Reject, "{rules}: {name}");
            let same = PolicyDoc::from_value(json!({ "policy": "p", rules: { name: "allow" }, "signals_off": [name] })).unwrap();
            assert!(same.check_signals_off().is_ok(), "says the same twice");
            assert_eq!(action(&same.into_policy("1").unwrap(), name, 0.9), Action::Allow, "{rules}: {name}");
        }
    }
}

/// A runtime policy's document compiles to the same policy again, what is off included.
#[test]
fn a_compiled_policy_reads_back_as_itself() {
    let policy = compiled(balanced(json!({ "signals_off": ["sensitive.email", "sensitive.secret.password"] })));
    let back = PolicyDoc::from_policy(&policy).into_policy("1").unwrap();
    assert_eq!((&back.signals_off, &back.category_overrides, &back.critical_signals), (&policy.signals_off, &policy.category_overrides, &policy.critical_signals));
    assert_eq!(back.signals_off.names(), ["sensitive.email"]);
}
