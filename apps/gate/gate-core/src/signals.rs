//! Every signal the engine reports, by name: what a policy document's `signals_off` may name
//! ([`crate::PolicyDoc::signals_off`]), and what stays on beside it.
//!
//! A policy can't say "all but these": of the overrides that match a signal the most severe counts, so a family that is on
//! lets none of its kinds through. A document says it instead, and where it is compiled a family with a kind taken out
//! becomes the list of all that this engine knows but those ([`all_but`]). So a kind that a later engine learns is on with
//! that engine, whenever the document was saved. That holds as long as the list is whole: `tests/signal_names.rs` fails
//! when a source names a signal that isn't on it, or puts one together, and a build with debug assertions stops at a verdict
//! with one ([`is_listed`]).

use std::collections::BTreeMap;

use crate::policy::signal_name_matches;
use crate::{more_severe, Action};

/// The signals, sorted. Of those that a rule pack brings (`pattern.ward.tag_breakout`) the family: their names are data.
pub const SIGNALS: &[&str] = &[
    "pattern.instruction_override",
    "pattern.jailbreak_template",
    "pattern.role_swap",
    "pattern.system_prompt_probe",
    "pattern.ward",
    "sensitive.bank_account",
    "sensitive.card",
    "sensitive.custom_term",
    "sensitive.date_of_birth",
    "sensitive.driver_license",
    "sensitive.email",
    "sensitive.iban",
    "sensitive.medical_record",
    "sensitive.national_id",
    "sensitive.passport",
    "sensitive.person",
    "sensitive.phone",
    "sensitive.routing_number",
    "sensitive.secret.adyen_key",
    "sensitive.secret.age_key",
    "sensitive.secret.airtable_token",
    "sensitive.secret.anthropic_key",
    "sensitive.secret.api_key",
    "sensitive.secret.archangel_key",
    "sensitive.secret.asana_token",
    "sensitive.secret.assignment",
    "sensitive.secret.atlassian_token",
    "sensitive.secret.auth0_secret",
    "sensitive.secret.aws_access_key_id",
    "sensitive.secret.aws_bedrock_key",
    "sensitive.secret.aws_secret_access_key",
    "sensitive.secret.aws_session_token",
    "sensitive.secret.azure_client_secret",
    "sensitive.secret.azure_devops_token",
    "sensitive.secret.azure_key",
    "sensitive.secret.azure_sas",
    "sensitive.secret.bearer_token",
    "sensitive.secret.bitbucket_token",
    "sensitive.secret.brevo_key",
    "sensitive.secret.circleci_token",
    "sensitive.secret.cloudflare_token",
    "sensitive.secret.cohere_key",
    "sensitive.secret.connection_string",
    "sensitive.secret.crates_token",
    "sensitive.secret.databricks_token",
    "sensitive.secret.datadog_key",
    "sensitive.secret.digitalocean_token",
    "sensitive.secret.discord_token",
    "sensitive.secret.discord_webhook",
    "sensitive.secret.docker_token",
    "sensitive.secret.doppler_token",
    "sensitive.secret.dropbox_token",
    "sensitive.secret.elevenlabs_key",
    "sensitive.secret.figma_token",
    "sensitive.secret.fireworks_key",
    "sensitive.secret.fly_token",
    "sensitive.secret.github_token",
    "sensitive.secret.gitlab_token",
    "sensitive.secret.google_access_token",
    "sensitive.secret.google_api_key",
    "sensitive.secret.google_oauth_secret",
    "sensitive.secret.grafana_token",
    "sensitive.secret.groq_key",
    "sensitive.secret.heroku_key",
    "sensitive.secret.hubspot_token",
    "sensitive.secret.huggingface_token",
    "sensitive.secret.jfrog_token",
    "sensitive.secret.jwt",
    "sensitive.secret.langsmith_key",
    "sensitive.secret.linear_key",
    "sensitive.secret.mailchimp_key",
    "sensitive.secret.mailgun_key",
    "sensitive.secret.mistral_key",
    "sensitive.secret.mongodb_secret",
    "sensitive.secret.neon_key",
    "sensitive.secret.netlify_token",
    "sensitive.secret.newrelic_key",
    "sensitive.secret.notion_token",
    "sensitive.secret.npm_token",
    "sensitive.secret.nuget_key",
    "sensitive.secret.nvidia_key",
    "sensitive.secret.okta_token",
    "sensitive.secret.onepassword_token",
    "sensitive.secret.openai_key",
    "sensitive.secret.openrouter_key",
    "sensitive.secret.pagerduty_key",
    "sensitive.secret.password",
    "sensitive.secret.paypal_token",
    "sensitive.secret.perplexity_key",
    "sensitive.secret.pinecone_key",
    "sensitive.secret.plaid_token",
    "sensitive.secret.planetscale_token",
    "sensitive.secret.posthog_key",
    "sensitive.secret.postman_key",
    "sensitive.secret.postmark_token",
    "sensitive.secret.private_key",
    "sensitive.secret.pulumi_token",
    "sensitive.secret.pypi_token",
    "sensitive.secret.render_key",
    "sensitive.secret.replicate_token",
    "sensitive.secret.resend_key",
    "sensitive.secret.rubygems_key",
    "sensitive.secret.sendgrid_key",
    "sensitive.secret.sentry_token",
    "sensitive.secret.shopify_token",
    "sensitive.secret.slack_token",
    "sensitive.secret.slack_webhook",
    "sensitive.secret.sonar_token",
    "sensitive.secret.square_token",
    "sensitive.secret.stripe_key",
    "sensitive.secret.supabase_key",
    "sensitive.secret.tailscale_key",
    "sensitive.secret.teams_webhook",
    "sensitive.secret.telegram_token",
    "sensitive.secret.terraform_token",
    "sensitive.secret.together_key",
    "sensitive.secret.twilio_key",
    "sensitive.secret.vault_token",
    "sensitive.secret.vercel_token",
    "sensitive.secret.wandb_key",
    "sensitive.secret.xai_key",
    "sensitive.ssn",
    "sensitive.stray.saturated",
    "sensitive.tax_id",
    "sensitive.term.saturated",
    "statistical.charset_anomaly",
    "statistical.entropy_spike",
    "statistical.length_outlier",
    "statistical.repetition",
    "statistical.ward",
    "structural.bidi_control",
    "structural.comment_smuggling",
    "structural.encoded_payload",
    "structural.invisible_format",
    "structural.role_token",
    "structural.tag_smuggling",
    "structural.variation_selector_smuggling",
    "structural.ward",
    "structural.zero_width",
];

/// Whether the list has this one, or its family if a rule pack brought it.
pub(crate) fn is_listed(name: &str) -> bool {
    let of_a_pack = |(family, _): (usize, _)| SIGNALS.binary_search(&&name[..family + ".ward".len()]).is_ok();
    SIGNALS.binary_search(&name).is_ok() || name.match_indices(".ward.").next().is_some_and(of_a_pack)
}

/// Whether a document may turn this one off. Not a rule pack's, which come and go, and not a search that gave up
/// (`….saturated`): it stands for what nobody read.
pub(crate) fn can_be_off(name: &str) -> bool {
    SIGNALS.binary_search(&name).is_ok() && !name.ends_with(".ward") && !name.ends_with(".saturated")
}

/// `rules` as they are without what is `off`: each that covers one becomes a rule for every other name it covers among
/// those that are `known`, with the same action. Of two rules for a name the more severe stays, as where a signal is judged.
/// One that allows its family stays as it is: it holds nothing that is off, and what it covers isn't off by name.
pub(crate) fn all_but(rules: BTreeMap<String, Action>, off: &[&str], known: &[&str]) -> BTreeMap<String, Action> {
    let mut list = BTreeMap::new();
    let mut add = |name: String, action: Action| {
        list.entry(name).and_modify(|now| *now = more_severe(*now, action)).or_insert(action);
    };
    for (key, action) in rules {
        if action != Action::Allow && off.iter().any(|name| signal_name_matches(&key, name)) {
            let others = known.iter().filter(|name| signal_name_matches(&key, name) && !off.contains(name));
            others.for_each(|name| add(name.to_string(), action));
        } else {
            add(key, action);
        }
    }
    list
}
