//! The kinds of keys: one table, a row for each. The shapes are from the providers' own documents and from rule lists
//! under the MIT and Apache licenses (gitleaks, betterleaks, microsoft/security-utilities, kingfisher).
//!
//! A key that anyone may see has no row: Stripe's and Clerk's `pk_live_…`, Supabase's `sb_publishable_…`, New Relic's
//! `NRJS-…`, PostHog's `phc_…`, Square's `sq0idp-…`. Google's `AIza…` has one: a key for maps in a web page looks like one
//! for Gemini, which costs money.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind, PatternID};
use once_cell::sync::Lazy;

use super::shape::Part::{All, Maybe, Run, Tail, Text};
use super::shape::{is, read, turns, Class, Part, ALNUM, ANY_HEX, AT, BASE64, CAPITALS, DASH, DIGIT, DJANGO, DOT, EQUALS, HEX, ON, PERCENT, SMALL, TILDE, UNDERSCORE, URL, VISIBLE};
use super::words;
use crate::escapes;

/// A kind of key.
pub(crate) struct Key {
    pub signal: &'static str,
    /// What tells it, one of these, in its place in the key.
    pub starts: &'static [&'static str],
    pub(super) place: Place,
    /// What follows, or, for one that nothing tells by itself, all of it.
    pub(super) parts: &'static [Part],
    pub(super) check: Check,
    /// How the provider is called, in small letters and digits only: beside one of these, a value of just this shape is
    /// its key.
    pub names: &'static [&'static str],
}

/// Where in a key stands what tells it.
pub(super) enum Place {
    Start,
    /// The same, but what stands before it may be glued to it: an address.
    Address,
    /// Before it: a name and a `=`.
    Before,
    /// In it, after so many characters of a kind.
    Within(Class, usize, usize),
}

pub(super) enum Check {
    Any,
    /// More than one letter over and over (`npm_xxxx…`).
    Varied,
    /// Too short to be more than no plain word.
    Mixed,
    /// What starts it is short, or starts names in code too.
    Random,
    /// Random, and what tells it is a variable of an address (`?sig=…`, `&amp;sig=…`, `\u0026sig=…`).
    InAddress,
    /// Its first letters are the digits of an account, in base64.
    Discord,
    /// The provider's name stands near.
    Near(&'static str),
}

pub(super) const AWS_ID: &str = "sensitive.secret.aws_access_key_id";
pub(super) const AWS_SECRET: &str = "sensitive.secret.aws_secret_access_key";
pub(super) const TWILIO: &str = "sensitive.secret.twilio_key";

const fn key(signal: &'static str, starts: &'static [&'static str], parts: &'static [Part]) -> Key {
    Key { signal, starts, place: Place::Start, parts, check: Check::Varied, names: &[] }
}

/// One that only its provider's name beside it tells from another random value.
const fn named(signal: &'static str, names: &'static [&'static str], parts: &'static [Part]) -> Key {
    Key { signal, starts: &[], place: Place::Start, parts, check: Check::Varied, names }
}

impl Key {
    const fn random(self) -> Key {
        Key { check: Check::Random, ..self }
    }

    const fn check(self, check: Check) -> Key {
        Key { check, ..self }
    }

    const fn place(self, place: Place) -> Key {
        Key { place, ..self }
    }
}

const BASE64_END: Part = Tail(&[Text("="), Maybe(&[Text("=")])]);
const UUID: Part = All(&[Run(HEX, 8, 8), Text("-"), Run(HEX, 4, 4), Text("-"), Run(HEX, 4, 4), Text("-"), Run(HEX, 4, 4), Text("-"), Run(HEX, 12, 12)]);

pub(crate) static KEYS: &[Key] = &[
    // The product's own (`gate-server` `manage::new_key`).
    key("sensitive.secret.archangel_key", &["am_live_"], &[Run(ALNUM, 43, 43)]).check(Check::Any),
    // Models
    key("sensitive.secret.openai_key", &["sk-"], &[Run(URL, 16, ON)]).check(Check::Any),
    key("sensitive.secret.anthropic_key", &["sk-ant-"], &[Run(URL, 20, ON)]).check(Check::Any),
    key("sensitive.secret.openrouter_key", &["sk-or-"], &[Run(URL, 20, ON)]),
    key("sensitive.secret.huggingface_token", &["hf_", "api_org_"], &[Run(ALNUM, 30, ON)]),
    key("sensitive.secret.groq_key", &["gsk_"], &[Run(ALNUM, 40, ON)]),
    key("sensitive.secret.xai_key", &["xai-"], &[Run(URL, 60, ON)]),
    key("sensitive.secret.perplexity_key", &["pplx-"], &[Run(ALNUM, 40, ON)]),
    key("sensitive.secret.replicate_token", &["r8_"], &[Run(ALNUM, 37, 37)]),
    named("sensitive.secret.mistral_key", &["mistral"], &[Run(ALNUM, 32, 32)]),
    named("sensitive.secret.cohere_key", &["cohere", "coapikey"], &[Run(ALNUM, 40, 40)]),
    key("sensitive.secret.together_key", &["tgp_v1_"], &[Run(URL, 40, ON)]),
    named("sensitive.secret.together_key", &["together"], &[Run(HEX, 64, 64)]),
    key("sensitive.secret.fireworks_key", &["fw_"], &[Run(ALNUM, 24, 24)]).random(),
    key("sensitive.secret.fireworks_key", &["fw_"], &[Run(ALNUM, 42, 44)]).random(),
    key("sensitive.secret.elevenlabs_key", &["sk_"], &[Run(HEX, 48, 48)]),
    named("sensitive.secret.elevenlabs_key", &["elevenlabs", "xiapikey"], &[Run(HEX, 32, 32)]),
    key("sensitive.secret.nvidia_key", &["nvapi-"], &[Run(URL, 40, ON)]),
    key("sensitive.secret.langsmith_key", &["lsv2_pt_", "lsv2_sk_"], &[Run(HEX, 32, 32), Text("_"), Run(HEX, 10, 10)]),
    key("sensitive.secret.pinecone_key", &["pcsk_"], &[Run(ALNUM, 4, 8), Text("_"), Run(ALNUM, 50, ON)]),
    key("sensitive.secret.wandb_key", &["wandb_v1_"], &[Run(ALNUM | UNDERSCORE, 60, ON)]),
    named("sensitive.secret.wandb_key", &["wandb", "weightsandbiases"], &[Run(HEX, 40, 40)]),
    // Clouds
    key(AWS_ID, &["AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "APKA"], &[Run(CAPITALS | DIGIT, 16, 16)]).check(Check::Any),
    // A temporary session's, longer than any value beside its name may be.
    key("sensitive.secret.aws_session_token", &["IQoJb3JpZ2lu", "FwoGZXIvYXdz", "FQoGZXIvYXdz"], &[Run(BASE64 | PERCENT, 100, ON), BASE64_END]),
    named(AWS_SECRET, &["aws", "amazon", "secretaccesskey"], &[Run(BASE64, 40, 40)]),
    key("sensitive.secret.aws_bedrock_key", &["ABSK"], &[Run(BASE64, 90, ON), BASE64_END]),
    key("sensitive.secret.aws_bedrock_key", &["bedrock-api-key-"], &[Run(BASE64, 40, ON), BASE64_END]),
    key("sensitive.secret.google_api_key", &["AIza"], &[Run(URL, 35, 35)]).check(Check::Any),
    key("sensitive.secret.google_api_key", &["AQ.Ab"], &[Run(URL, 40, ON)]),
    key("sensitive.secret.google_oauth_secret", &["GOCSPX-"], &[Run(URL, 20, ON)]),
    key("sensitive.secret.google_access_token", &["ya29."], &[Run(URL | DOT, 20, ON)]),
    // A refresh token.
    key("sensitive.secret.google_access_token", &["1//0"], &[Run(URL, 40, ON)]),
    // Of a new Django project: fifty characters, signs among them.
    key(super::ANY, &["django-insecure-"], &[Run(DJANGO, 50, 50)]),
    // Connection strings: storage, Cosmos DB, Service Bus, Event Hubs, IoT, Communication Services.
    key("sensitive.secret.azure_key", &["AccountKey=", "SharedAccessKey=", "accesskey=", "AccessKey="], &[Run(BASE64, 40, ON), BASE64_END]).place(Place::Before),
    // Microsoft marks its newer keys in the middle, for scanners to find.
    key("sensitive.secret.azure_key", &["+ASt", "+ABa", "ACDb", "+AMC", "APIM"], &[Run(BASE64, 6, 6), Text("==")]).place(Place::Within(BASE64, 76, 76)),
    key("sensitive.secret.azure_key", &["+ASb", "+AEh", "+ARm", "AIoT", "AzCa", "AZEG"], &[Run(BASE64, 6, 6), Text("=")]).place(Place::Within(BASE64, 33, 33)),
    key("sensitive.secret.azure_key", &["+ACR", "AzSe"], &[Run(BASE64, 6, 6)]).place(Place::Within(BASE64, 42, 42)),
    key("sensitive.secret.azure_key", &["AzFu"], &[Run(URL, 6, 8), BASE64_END]).place(Place::Within(URL, 44, 44)),
    key("sensitive.secret.azure_key", &["JQQJ9"], &[Run(ALNUM, 27, 27)]).place(Place::Within(ALNUM, 52, 52)),
    named("sensitive.secret.azure_key", &["azure", "cognitiveservices", "ocpapimsubscription"], &[Run(HEX, 32, 32)]),
    key("sensitive.secret.azure_devops_token", &["AZDO"], &[Run(ALNUM, 4, 4)]).place(Place::Within(ALNUM, 76, 76)),
    key("sensitive.secret.azure_client_secret", &["0Q~", "1Q~", "2Q~", "3Q~", "4Q~", "5Q~", "6Q~", "7Q~", "8Q~", "9Q~"], &[Run(URL | DOT | TILDE, 31, 34)]).place(Place::Within(URL | DOT | TILDE, 3, 3)),
    // A shared access signature, and the webhooks of Teams and Power Automate that end in one.
    key("sensitive.secret.azure_sas", &["sig="], &[Run(BASE64 | PERCENT | DASH | UNDERSCORE, 40, 100), BASE64_END]).check(Check::InAddress).place(Place::Before),
    // A function's own, in its address.
    key("sensitive.secret.azure_key", &["code="], &[Run(BASE64 | PERCENT | DASH | UNDERSCORE, 40, 100), BASE64_END]).check(Check::Near(".azurewebsites.net")).place(Place::Before),
    key("sensitive.secret.digitalocean_token", &["dop_v1_", "doo_v1_", "dor_v1_", "dos_v1_"], &[Run(HEX, 64, 64)]),
    key("sensitive.secret.heroku_key", &["HRKU-"], &[Run(URL, 36, ON)]),
    named("sensitive.secret.heroku_key", &["heroku"], &[UUID]),
    key("sensitive.secret.fly_token", &["fo1_"], &[Run(URL, 40, ON)]),
    key("sensitive.secret.fly_token", &["fm1r_", "fm1a_", "fm2_"], &[Run(BASE64, 60, ON), BASE64_END]),
    key("sensitive.secret.render_key", &["rnd_"], &[Run(ALNUM, 24, ON)]).random(),
    key("sensitive.secret.vercel_token", &["vcp_", "vci_", "vca_", "vcr_", "vck_"], &[Run(URL, 24, ON)]).random(),
    named("sensitive.secret.vercel_token", &["vercel"], &[Run(ALNUM, 24, 24)]),
    key("sensitive.secret.netlify_token", &["nfp_", "nfc_", "nfo_", "nfu_", "nfb_"], &[Run(ALNUM | UNDERSCORE, 30, ON)]).random(),
    named("sensitive.secret.netlify_token", &["netlify"], &[Run(URL, 40, 46)]),
    key("sensitive.secret.cloudflare_token", &["cfk_", "cfut_", "cfat_", "cfoat_"], &[Run(URL | DOT, 40, ON)]).random(),
    key("sensitive.secret.cloudflare_token", &["v1.0-"], &[Run(HEX, 24, 24), Text("-"), Run(HEX, 146, 146)]),
    named("sensitive.secret.cloudflare_token", &["cloudflare", "cfapi", "cftoken"], &[Run(URL, 37, 45)]),
    // Code and packages
    key("sensitive.secret.github_token", &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], &[Run(ALNUM, 36, ON)]).check(Check::Any),
    // Since April 2026: the app's number and a JWT.
    key("sensitive.secret.github_token", &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], &[Run(ALNUM, 1, 24), Text("_eyJ"), Run(URL | DOT, 20, ON)]),
    key("sensitive.secret.github_token", &["github_pat_"], &[Run(ALNUM | UNDERSCORE, 22, ON)]).check(Check::Any),
    // A newer one has two parts more, with a dot before each.
    key(
        "sensitive.secret.gitlab_token",
        &[
            "glpat-", "gldt-", "glrt-", "glrtr-", "glptt-", "glft-", "glsoat-", "glcbt-", "glimt-", "gloas-", "glffct-", "glagent-", "glwt-", "gljsrt-", "glhcat-", "GR1348941",
        ],
        &[Run(URL, 20, ON), Tail(&[Text("."), Run(ALNUM, 2, 9), Tail(&[Text("."), Run(ALNUM, 7, 9)])])],
    )
    .check(Check::Any),
    key("sensitive.secret.atlassian_token", &["ATATT", "ATCTT"], &[Run(URL | EQUALS, 50, ON)]),
    key("sensitive.secret.bitbucket_token", &["ATBB"], &[Run(ALNUM, 32, 32)]).random(),
    key("sensitive.secret.bitbucket_token", &["BBDC-"], &[Run(BASE64, 32, ON), BASE64_END]),
    named("sensitive.secret.bitbucket_token", &["bitbucket"], &[Run(URL | EQUALS, 64, 76)]),
    key("sensitive.secret.npm_token", &["npm_"], &[Run(ALNUM, 36, 36)]),
    key("sensitive.secret.pypi_token", &["pypi-AgE"], &[Run(URL, 50, ON)]),
    key("sensitive.secret.rubygems_key", &["rubygems_"], &[Run(HEX, 48, 48)]),
    key("sensitive.secret.crates_token", &["cio"], &[Run(ALNUM, 32, 32)]).random(),
    key("sensitive.secret.nuget_key", &["oy2"], &[Run(SMALL | DIGIT, 43, 43)]),
    key("sensitive.secret.docker_token", &["dckr_pat_", "dckr_oat_"], &[Run(URL, 20, ON)]),
    key("sensitive.secret.circleci_token", &["CCIPAT_", "CCIPRJ_"], &[Run(ALNUM, 16, 32), Text("_"), Run(HEX, 40, 40)]),
    key("sensitive.secret.sonar_token", &["squ_", "sqp_", "sqa_"], &[Run(HEX, 40, 40)]),
    key("sensitive.secret.jfrog_token", &["AKCp"], &[Run(ALNUM, 60, 80)]).random(),
    key("sensitive.secret.postman_key", &["PMAK-"], &[Run(HEX, 24, 24), Text("-"), Run(HEX, 34, 34)]),
    // Data
    key("sensitive.secret.supabase_key", &["sbp_"], &[Run(ALNUM | UNDERSCORE, 40, ON)]),
    key("sensitive.secret.supabase_key", &["sb_secret_"], &[Run(URL, 20, ON)]),
    key("sensitive.secret.planetscale_token", &["pscale_tkn_", "pscale_oauth_", "pscale_pw_"], &[Run(URL | DOT | EQUALS, 30, ON)]),
    key("sensitive.secret.neon_key", &["napi_"], &[Run(ALNUM, 40, ON)]),
    // The passwords of its databases.
    key("sensitive.secret.neon_key", &["npg_"], &[Run(ALNUM, 12, 16)]).check(Check::Mixed),
    key("sensitive.secret.mongodb_secret", &["mdb_sa_sk_"], &[Run(URL, 30, ON)]),
    key("sensitive.secret.databricks_token", &["dapi"], &[Run(HEX, 32, 32), Maybe(&[Text("-"), Run(DIGIT, 1, 1)])]),
    // Work
    key("sensitive.secret.slack_token", &["xoxa-", "xoxb-", "xoxo-", "xoxp-", "xoxr-", "xoxs-"], &[Run(URL, 10, ON)]).check(Check::Any),
    key("sensitive.secret.slack_token", &["xapp-", "xwfp-", "xoxc-", "xoxe-", "xoxe.xoxb-", "xoxe.xoxp-", "xoxe.xapp-"], &[Run(URL, 20, ON)]),
    // A browser's session.
    key("sensitive.secret.slack_token", &["xoxd-"], &[Run(URL | BASE64 | PERCENT | EQUALS, 40, ON)]),
    key("sensitive.secret.slack_webhook", &["https://hooks.slack.com/services/", "https://hooks.slack.com/workflows/", "https://hooks.slack.com/triggers/"], &[Run(URL | BASE64, 20, ON)]).check(Check::Any).place(Place::Address),
    key("sensitive.secret.teams_webhook", &[".webhook.office.com/webhookb2/"], &[Run(URL | BASE64 | AT, 80, ON)]).place(Place::Within(URL, 1, 63)),
    key("sensitive.secret.discord_token", &["MT", "Mj", "Mz", "ND", "NT", "Nj", "Nz", "OD", "OT"], &[Run(ALNUM, 21, 27), Text("."), Run(URL, 6, 6), Text("."), Run(URL, 27, 40)]).check(Check::Discord),
    key("sensitive.secret.discord_webhook", &["discord.com/api/", "discordapp.com/api/"], &[Maybe(&[Text("v"), Run(DIGIT, 1, 2), Text("/")]), Text("webhooks/"), Run(DIGIT, 17, 20), Text("/"), Run(URL, 50, ON)]).place(Place::Address),
    key("sensitive.secret.telegram_token", &[":AA"], &[Run(URL, 33, 33)]).place(Place::Within(DIGIT, 8, 10)),
    // In the address of every request, `…/bot<token>/getMe`: with its `bot`, as a placeholder behind a letter never comes back.
    key("sensitive.secret.telegram_token", &["bot"], &[Run(DIGIT, 6, 12), Text(":"), Run(URL, 30, 40)]),
    named("sensitive.secret.telegram_token", &["telegram"], &[Run(DIGIT, 6, 12), Text(":"), Run(URL, 30, 40)]),
    key("sensitive.secret.linear_key", &["lin_api_", "lin_oauth_", "lin_wh_"], &[Run(ALNUM, 32, ON)]),
    key("sensitive.secret.notion_token", &["ntn_"], &[Run(ALNUM, 40, ON)]),
    key("sensitive.secret.notion_token", &["secret_"], &[Run(ALNUM, 43, 43)]).random(),
    key("sensitive.secret.asana_token", &["1/", "2/"], &[Run(DIGIT, 10, 20), Maybe(&[Text("/"), Run(DIGIT, 10, 20)]), Text(":"), Run(HEX, 32, 32)]),
    named("sensitive.secret.asana_token", &["asana"], &[Run(HEX, 32, 32)]),
    key("sensitive.secret.figma_token", &["figd_"], &[Run(URL, 36, ON)]),
    key("sensitive.secret.airtable_token", &["pat"], &[Run(ALNUM, 14, 14), Text("."), Run(HEX, 64, 64)]),
    named("sensitive.secret.airtable_token", &["airtable"], &[Text("key"), Run(ALNUM, 14, 14)]),
    key("sensitive.secret.hubspot_token", &["pat-na1-", "pat-na2-", "pat-na3-", "pat-eu1-", "pat-ap1-"], &[UUID]),
    key("sensitive.secret.dropbox_token", &["sl."], &[Run(URL | DOT, 120, ON)]).random(),
    // Mail and phone
    named(TWILIO, &["twilio"], &[Maybe(&[Text("SK")]), Run(HEX, 32, 32)]),
    key(TWILIO, &["SK"], &[Run(HEX, 32, 32)]).check(Check::Near("twilio")),
    key("sensitive.secret.sendgrid_key", &["SG."], &[Run(URL, 16, 32), Text("."), Run(URL, 32, 64)]).random(),
    named("sensitive.secret.mailgun_key", &["mailgun"], &[Maybe(&[Text("key-")]), Run(HEX, 32, 32), Maybe(&[Text("-"), Run(HEX, 8, 8), Text("-"), Run(HEX, 8, 8)])]),
    key("sensitive.secret.mailgun_key", &["key-"], &[Run(HEX, 32, 32)]).check(Check::Near("mailgun")),
    named("sensitive.secret.postmark_token", &["postmark"], &[UUID]),
    key("sensitive.secret.resend_key", &["re_"], &[Run(ALNUM, 6, 12), Text("_"), Run(ALNUM, 18, 32)]).random(),
    key("sensitive.secret.brevo_key", &["xkeysib-", "xsmtpsib-"], &[Run(HEX, 64, 64), Text("-"), Run(ALNUM, 16, 16)]),
    key("sensitive.secret.mailchimp_key", &["-us"], &[Run(DIGIT, 1, 2)]).place(Place::Within(HEX, 32, 32)),
    // Money and shops
    key("sensitive.secret.stripe_key", &["sk_live_", "sk_test_", "rk_live_", "rk_test_", "sk_org_live_", "sk_org_test_"], &[Run(ALNUM, 16, ON)]).check(Check::Any),
    key("sensitive.secret.stripe_key", &["whsec_"], &[Run(BASE64, 24, ON), BASE64_END]).check(Check::Any),
    key("sensitive.secret.shopify_token", &["shpat_", "shpca_", "shppa_", "shpss_", "shpua_"], &[Run(ANY_HEX, 32, 32)]),
    key("sensitive.secret.square_token", &["EAAA"], &[Run(URL | BASE64 | EQUALS, 60, 60)]).check(Check::Near("square")),
    key("sensitive.secret.square_token", &["sq0atp-", "sq0csp-"], &[Run(URL, 22, ON)]),
    key("sensitive.secret.paypal_token", &["A21AA"], &[Run(URL, 60, ON)]),
    named("sensitive.secret.paypal_token", &["paypal"], &[Run(URL, 78, 99)]),
    key("sensitive.secret.adyen_key", &["AQE"], &[Run(BASE64, 40, ON), BASE64_END, Text("-"), Run(BASE64, 40, 46), Text("=-"), Run(VISIBLE, 8, ON)]),
    key("sensitive.secret.plaid_token", &["access-production-", "access-development-", "access-sandbox-"], &[UUID]),
    named("sensitive.secret.plaid_token", &["plaid"], &[Run(HEX, 30, 30)]),
    // Sign-in, and stores of secrets
    named("sensitive.secret.auth0_secret", &["auth0"], &[Run(URL, 64, 64)]),
    named("sensitive.secret.okta_token", &["okta"], &[Text("00"), Run(URL, 40, 40)]),
    key("sensitive.secret.vault_token", &["hvs.", "hvb.", "hvr."], &[Run(URL, 20, ON)]),
    key("sensitive.secret.terraform_token", &[".atlasv1."], &[Run(URL | EQUALS, 60, 70)]).place(Place::Within(ALNUM, 14, 14)),
    key("sensitive.secret.pulumi_token", &["pul-"], &[Run(HEX, 40, 40)]),
    key(
        "sensitive.secret.doppler_token",
        &["dp.pt.", "dp.st.", "dp.ct.", "dp.sa.", "dp.said.", "dp.scim.", "dp.audit."],
        &[Maybe(&[Run(URL, 1, 35), Text(".")]), Run(ALNUM, 40, ON)],
    ),
    key("sensitive.secret.onepassword_token", &["ops_eyJ"], &[Run(URL | BASE64, 60, ON), BASE64_END]),
    // The secret key of an account.
    key(
        "sensitive.secret.onepassword_token",
        &["A3-"],
        &[Run(CAPITALS | DIGIT, 6, 6), Text("-"), Run(CAPITALS | DIGIT, 6, 6), Text("-"), Run(CAPITALS | DIGIT, 5, 5), Text("-"), Run(CAPITALS | DIGIT, 5, 5), Text("-"), Run(CAPITALS | DIGIT, 5, 5), Text("-"), Run(CAPITALS | DIGIT, 5, 5)],
    ),
    key("sensitive.secret.age_key", &["AGE-SECRET-KEY-"], &[Run(CAPITALS | DIGIT | DASH, 50, ON)]),
    key("sensitive.secret.tailscale_key", &["tskey-"], &[Run(URL, 20, ON)]),
    // Watching over systems
    named("sensitive.secret.datadog_key", &["datadog", "ddapikey", "ddapplicationkey", "ddappkey"], &[Run(HEX, 32, 40)]),
    key("sensitive.secret.newrelic_key", &["NRAK-", "NRII-", "NRIQ-"], &[Run(URL, 24, 40)]),
    key("sensitive.secret.newrelic_key", &["NRAL"], &[]).place(Place::Within(ALNUM, 30, 40)),
    key("sensitive.secret.sentry_token", &["sntrys_"], &[Run(BASE64 | EQUALS | UNDERSCORE, 60, ON)]),
    key("sensitive.secret.sentry_token", &["sntryu_"], &[Run(HEX, 64, 64)]),
    named("sensitive.secret.sentry_token", &["sentry"], &[Run(HEX, 64, 64)]),
    named("sensitive.secret.pagerduty_key", &["pagerduty"], &[Run(URL | BASE64, 20, 20)]),
    named("sensitive.secret.pagerduty_key", &["pagerduty"], &[Run(HEX, 32, 32)]),
    key("sensitive.secret.grafana_token", &["glsa_"], &[Run(ALNUM, 32, 32), Text("_"), Run(ANY_HEX, 8, 8)]),
    key("sensitive.secret.grafana_token", &["glc_", "eyJrIjoi"], &[Run(BASE64, 40, ON), BASE64_END]),
    key("sensitive.secret.posthog_key", &["phx_"], &[Run(URL, 40, ON)]),
];

/// Finds what tells every kind at once; the longer of two that start alike goes first. A DFA: half a megabyte, where the
/// smaller automaton makes every text in code half a percent slower.
pub(super) static STARTS: Lazy<AhoCorasick> =
    Lazy::new(|| AhoCorasick::builder().kind(Some(AhoCorasickKind::DFA)).match_kind(MatchKind::LeftmostLongest).build(KEYS.iter().flat_map(|key| key.starts).chain(&[ACCOUNT])).expect("valid starts"));

/// What the ID of an account at Twilio starts with. It is no secret, but its token stands beside it.
const ACCOUNT: &str = "AC";

pub(super) fn is_account(start: PatternID) -> bool {
    start.as_usize() == STARTING.len()
}

/// Where the ID of an account that starts at `at` ends.
pub(super) fn account(text: &str, at: usize) -> Option<usize> {
    let word = |i: usize| text.as_bytes().get(i).is_some_and(|&b| is(b, ALNUM | UNDERSCORE));
    let end = read(text.as_bytes(), at + ACCOUNT.len(), &[Run(HEX, 32, 32)])?;
    (!(at > 0 && word(at - 1)) && !word(end)).then_some(end)
}

/// For each start of [`STARTS`], the kinds that start so, and with how many of its letters: `sk-ant-` is also `sk-`.
static STARTING: Lazy<Vec<Vec<(&'static Key, usize)>>> = Lazy::new(|| {
    let all: Vec<(&'static Key, &'static str)> = KEYS.iter().flat_map(|key| key.starts.iter().map(move |start| (key, *start))).collect();
    let kinds = |start: &str| {
        let mut kinds: Vec<_> = all.iter().filter(|(_, other)| start.starts_with(other)).map(|&(key, other)| (key, other.len())).collect();
        kinds.sort_by_key(|&(_, len)| std::cmp::Reverse(len));
        kinds
    };
    all.iter().map(|(_, start)| kinds(start)).collect()
});

pub(super) fn starting(start: PatternID) -> &'static [(&'static Key, usize)] {
    &STARTING[start.as_usize()]
}

/// How far around a key its provider's name is looked for.
const NEAR: usize = 200;

impl Key {
    /// The key of this kind that `text[from..body]` tells, if it is one: a word of its own.
    pub(super) fn at(&self, text: &str, from: usize, body: usize) -> Option<(usize, usize)> {
        let bytes = text.as_bytes();
        let word = |at: usize| bytes.get(at).is_some_and(|&b| is(b, ALNUM | UNDERSCORE));
        let start = match self.place {
            Place::Start | Place::Address => from,
            Place::Before => body,
            Place::Within(class, least, most) => {
                let n = bytes[..from].iter().rev().take(most + 1).take_while(|&&b| is(b, class)).count();
                // A sign before it isn't its own: `+` in a diff, `/`, `~~`.
                let n = if n > most && !word(from - n) { most } else { n };
                (least..=most).contains(&n).then_some(from - n)?
            }
        };
        // What stands before it, if that may be a part of it: `\nghp_…` and `_ghp_…_` hold one all the same.
        let glued = !matches!(self.place, Place::Before | Place::Address) && start > 0 && word(start - 1);
        if glued && !escapes::begins_word(text, start) {
            return None;
        }
        let marks = if glued { bytes[..start].iter().rev().take(escapes::MARKS).take_while(|&&b| b == b'_').count() } else { 0 };
        // The full stop after it is the sentence's, and as many `_` as stand before it are Markdown's.
        let value = text.get(start..read(bytes, body, self.parts)?)?.trim_end_matches('.');
        let closing = value.bytes().rev().take(marks).take_while(|&b| b == b'_').count();
        let end = start + value.len() - closing;
        if end < body || word(end) && !escapes::ends_word(text, end) {
            return None;
        }
        let value = &text[start..end];
        let ok = match self.check {
            Check::Any => true,
            Check::Varied => words::varied(value),
            Check::Mixed => words::varied(value) && value.bytes().any(|b| is(b, CAPITALS | DIGIT)),
            Check::Random => words::random(&text[body..end]),
            Check::InAddress => (["?", "&", ";", "u0026"].iter().any(|before| text[..from].ends_with(before))) && words::random(value),
            Check::Discord => bytes[start..].as_chunks().0.iter().take(4).all(digits_in_base64),
            Check::Near(name) => {
                let near = &bytes[start.saturating_sub(NEAR)..bytes.len().min(end + NEAR)];
                near.windows(name.len()).any(|word| word.eq_ignore_ascii_case(name.as_bytes()))
            }
        };
        ok.then_some((start, end))
    }

    /// Whether `value`, beside the provider's name, is just such a key.
    pub(super) fn is(&self, value: &str) -> bool {
        read(value.as_bytes(), 0, self.parts) == Some(value.len()) && words::varied(value)
    }
}

/// Whether four characters of base64 are three digits.
fn digits_in_base64(four: &[u8; 4]) -> bool {
    matches!(four, [b'M'..=b'O', b'D' | b'T' | b'j' | b'z', b'A' | b'E' | b'I' | b'M' | b'Q' | b'U' | b'Y' | b'c' | b'g' | b'k', b'w'..=b'z' | b'0'..=b'5'])
}

/// Whether `value` can be the token of the account whose ID stands before it.
pub(super) fn is_twilio_token(value: &str) -> bool {
    read(value.as_bytes(), 0, &[Run(HEX, 32, 32)]) == Some(value.len()) && words::varied(value)
}

/// Whether `value` can be the secret of an AWS access key ID that stands near: exactly as long, and random.
pub(super) fn is_aws_secret(value: &str) -> bool {
    let has = |class: fn(&u8) -> bool| value.bytes().any(|b| class(&b));
    value.len() == 40 && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && value.bytes().any(|b| is(b, DIGIT | !ALNUM)) && turns(value.as_bytes()) >= 6
}
