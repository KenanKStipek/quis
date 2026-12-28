//! A team's guardrails on a person's computer: who wins (`conformance/aam/team.json`, `win_cases`).
//!
//! The team sets a floor: the stricter of the team's and the person's own settings holds, so nobody can switch
//! protection off on somebody else's computer. This module only decides; it reads no file, no network and no clock.
//! [`crate::Engine::apply_team`] puts the answer in force, in a running session too.

use crate::engine::CustomTerm;
use crate::pipeline::{FailMode, JudgeTools};

/// The eight kinds of PII that have a switch, in the order everything lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PiiKind {
    Emails,
    Phones,
    Cards,
    SocialSecurity,
    BirthDates,
    PassportsLicenses,
    MedicalTax,
    BankAccounts,
}

impl PiiKind {
    pub const ALL: [PiiKind; 8] = [
        PiiKind::Emails,
        PiiKind::Phones,
        PiiKind::Cards,
        PiiKind::SocialSecurity,
        PiiKind::BirthDates,
        PiiKind::PassportsLicenses,
        PiiKind::MedicalTax,
        PiiKind::BankAccounts,
    ];

    /// Its name in the document, in the files and on the command line.
    pub fn id(self) -> &'static str {
        match self {
            PiiKind::Emails => "emails",
            PiiKind::Phones => "phones",
            PiiKind::Cards => "cards",
            PiiKind::SocialSecurity => "social_security",
            PiiKind::BirthDates => "birth_dates",
            PiiKind::PassportsLicenses => "passports_licenses",
            PiiKind::MedicalTax => "medical_tax",
            PiiKind::BankAccounts => "bank_accounts",
        }
    }

    /// The kind with this [`PiiKind::id`]; `None` for one that this quis doesn't know.
    pub fn parse(id: &str) -> Option<PiiKind> {
        PiiKind::ALL.into_iter().find(|kind| kind.id() == id)
    }

    /// How quis names it to a person.
    pub fn name(self) -> &'static str {
        match self {
            PiiKind::Emails => "emails",
            PiiKind::Phones => "phone numbers",
            PiiKind::Cards => "card numbers",
            PiiKind::SocialSecurity => "Social Security numbers",
            PiiKind::BirthDates => "dates of birth",
            PiiKind::PassportsLicenses => "passport and driver’s license numbers",
            PiiKind::MedicalTax => "medical and tax numbers",
            PiiKind::BankAccounts => "bank account numbers",
        }
    }

    /// The engine's signals for it.
    pub fn signals(self) -> &'static [&'static str] {
        match self {
            PiiKind::Emails => &["sensitive.email"],
            PiiKind::Phones => &["sensitive.phone"],
            PiiKind::Cards => &["sensitive.card"],
            PiiKind::SocialSecurity => &["sensitive.ssn"],
            PiiKind::BirthDates => &["sensitive.date_of_birth"],
            PiiKind::PassportsLicenses => &["sensitive.passport", "sensitive.driver_license"],
            PiiKind::MedicalTax => &["sensitive.medical_record", "sensitive.tax_id", "sensitive.national_id"],
            PiiKind::BankAccounts => &["sensitive.iban", "sensitive.bank_account", "sensitive.routing_number"],
        }
    }

    /// The placeholder categories quis counts it under.
    pub fn categories(self) -> &'static [&'static str] {
        match self {
            PiiKind::Emails => &["EMAIL"],
            PiiKind::Phones => &["PHONE"],
            PiiKind::Cards => &["CARD"],
            PiiKind::SocialSecurity => &["SSN"],
            PiiKind::BirthDates => &["DOB"],
            PiiKind::PassportsLicenses => &["PASSPORT", "LICENSE"],
            PiiKind::MedicalTax => &["RECORD", "TAXID", "NATIONALID"],
            PiiKind::BankAccounts => &["IBAN", "ACCOUNT", "ROUTING"],
        }
    }
}

/// What the team asks for: the part of its document that decides what holds here. (That it wants numbers is quis's own
/// business.)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamRules {
    /// The kinds that are on for everyone.
    pub pii: Vec<PiiKind>,
    /// When a check fails, nothing is sent, for everyone.
    pub hold_when_failing: bool,
    /// The team's own words.
    pub words: Vec<CustomTerm>,
}

/// The person's own settings on this computer, after flags, environment and file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// The ids of the policies (`policies.user`, `policies.document`).
    pub user: String,
    pub document: String,
    pub fail_mode: FailMode,
    pub judge_tools: JudgeTools,
    /// Names of people are masked (`names`).
    pub names: bool,
    /// Our cloud checks too (`remote.url` is set).
    pub hybrid: bool,
    /// `custom_terms`.
    pub words: Vec<CustomTerm>,
    /// The kinds this person has said yes to turning off here. Only a team has them: without one, none is off.
    pub off: Vec<PiiKind>,
}

impl Default for Own {
    /// What holds with an empty file.
    fn default() -> Self {
        Own {
            user: "aam.user".into(),
            document: "aam.document".into(),
            fail_mode: FailMode::Closed,
            judge_tools: JudgeTools::Mcp,
            names: false,
            hybrid: false,
            words: Vec::new(),
            off: Vec::new(),
        }
    }
}

/// The settings in force ([`in_force`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InForce {
    pub user: String,
    pub document: String,
    pub fail_mode: FailMode,
    pub judge_tools: JudgeTools,
    pub names: bool,
    /// The signals of the kinds that are off: the engine finds them and leaves them alone. Sorted.
    pub signals_off: Vec<&'static str>,
    pub words: Vec<CustomTerm>,
    /// What of [`Own::off`] is still the person's choice: this is what quis keeps. What the team asks for is forgotten
    /// as a choice, so that it stays masked should the team let go of it again.
    pub off: Vec<PiiKind>,
}

/// The settings in force: the stricter of the team's and the person's own; without a team, the person's own.
pub fn in_force(team: Option<&TeamRules>, own: &Own) -> InForce {
    let Some(team) = team else {
        return InForce {
            user: own.user.clone(),
            document: own.document.clone(),
            fail_mode: own.fail_mode,
            judge_tools: own.judge_tools,
            names: own.names,
            signals_off: Vec::new(),
            words: own.words.clone(),
            off: Vec::new(),
        };
    };
    let off: Vec<PiiKind> = PiiKind::ALL.into_iter().filter(|kind| own.off.contains(kind) && !team.pii.contains(kind)).collect();
    // In hybrid mode all of it stays masked: nothing goes to our cloud that this computer kept back before.
    let mut signals_off: Vec<&'static str> = if own.hybrid { Vec::new() } else { off.iter().flat_map(|kind| kind.signals()).copied().collect() };
    signals_off.sort_unstable();
    // The person named a word first: its category stays theirs.
    let mut words = own.words.clone();
    for word in &team.words {
        if words.iter().all(|w| w.value != word.value) {
            words.push(word.clone());
        }
    }
    // What they type: `aam.user` leaves an attack phrase standing. Whoever chose another policy had it removed.
    let user = if own.user == "aam.user" { "aam.user" } else { "aam.document" };
    InForce {
        user: user.into(),
        document: "aam.document".into(),
        fail_mode: if team.hold_when_failing { FailMode::Closed } else { own.fail_mode },
        judge_tools: match own.judge_tools {
            JudgeTools::None | JudgeTools::Mcp => JudgeTools::Mcp,
            JudgeTools::All => JudgeTools::All,
        },
        names: own.names,
        signals_off,
        words,
        off,
    }
}
