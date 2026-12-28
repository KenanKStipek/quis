//! The labels: which words name a personal number, and what each one's value must look like.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind, PatternID};
use once_cell::sync::Lazy;

use super::{shapes, Kind};
use crate::passwords::floor;

/// Whether a word such as "number" must stand between a label and its value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Number {
    /// No.
    Free,
    /// The label says it itself: "SS#", "tax ID", "Kontonummer".
    Said,
    /// Yes: "patient 12345678" may be anything.
    Needed,
    /// Yes, and "ID" is none: `account_id` and `passportId` are a program's.
    NotId,
    /// As [`Number::NotId`], or a word of banks near it: "checking account 123456789".
    Bank,
    /// No label but a word that calls: the number stands right behind it, or behind "at" and its like.
    Call,
    /// As [`Number::Call`], but only behind "at" and its like: "llama" is more than a call.
    CallTo,
}

/// A label. What stands between two words of a name may stand between its words: nothing (`socialSecurity`), a space, `_`,
/// `-`, `'s`.
pub(super) struct Label {
    phrase: &'static str,
    /// The word that is looked for, the words before it, and those after it.
    stem: &'static str,
    before: Vec<&'static str>,
    after: Vec<&'static str>,
    pub read: fn(&str, usize) -> Option<(usize, Kind)>,
    pub number: Number,
    /// Written as a name only: in capitals, or as a key or a variable is. In small letters it is a word of its own.
    name: bool,
}

impl Label {
    pub fn stem(&self) -> &'static str {
        self.stem
    }
}

type Read = fn(&str, usize) -> Option<(usize, Kind)>;

/// "Tax ID/SSN: 12-3456789": a form that takes both is filled in with either.
fn ssn(text: &str, at: usize) -> Option<(usize, Kind)> {
    shapes::ssn(text, at).map(|end| (end, Kind::Ssn)).or_else(|| shapes::printed_employer(text, at).map(|end| (end, Kind::TaxId)))
}

fn itin(text: &str, at: usize) -> Option<(usize, Kind)> {
    shapes::itin(text, at).map(|end| (end, Kind::TaxId)).or_else(|| ssn(text, at))
}

fn tax(text: &str, at: usize) -> Option<(usize, Kind)> {
    shapes::tax(text, at).map(|(end, ssn)| (end, if ssn { Kind::Ssn } else { Kind::TaxId }))
}

/// After "born" and its like: a date in digits, as records have it. One with the month's name stands in every
/// biography; there only a person who writes about themselves or their own counts.
fn born(text: &str, at: usize) -> Option<(usize, Kind)> {
    let end = shapes::birth_date(text, at)?;
    let before = text[floor(text, at.saturating_sub(60))..at].to_lowercase();
    let own = || ["i was born", "i am born", "i'm born", "ich bin ", "je suis ", "ik ben ", "sono ", "my name is ", "patient ", "applicant ", "insured "].iter().any(|s| before.contains(s)) || (before.contains("my ") && before.contains(" was born"));
    (shapes::in_digits(text, at, end) || own()).then_some((end, Kind::Birth))
}

/// Beside "NIF", which Portugal and Spain both have.
fn nif(text: &str, at: usize) -> Option<(usize, Kind)> {
    shapes::nif(text, at).map(|end| (end, Kind::TaxId)).or_else(|| shapes::dni(text, at).map(|end| (end, Kind::NationalId)))
}

/// Germany's and Austria's words for the social insurance are the same.
fn insured(text: &str, at: usize) -> Option<(usize, Kind)> {
    shapes::pension(text, at).or_else(|| shapes::austria(text, at)).map(|end| (end, Kind::NationalId))
}

/// Beside "license number" alone, which software has too: one with a letter first, where a driver is spoken of.
fn drivers(text: &str, at: usize) -> Option<(usize, Kind)> {
    let end = shapes::license_with_letter(text, at)?;
    let before = &text[floor(text, at.saturating_sub(96))..at];
    let is_driver = |w: String| matches!(w.as_str(), "driver" | "drivers" | "driving");
    let is_software = |w: String| matches!(w.as_str(), "software" | "printer" | "graphics" | "gpu" | "nvidia" | "device" | "kernel" | "audio" | "usb" | "version" | "install" | "installed");
    (words_of(before).any(is_driver) && !words_of(before).any(is_software)).then_some((end, Kind::License))
}

/// Beside `DL`, which is short for much: a number that starts with a letter, or any behind the name of a state.
fn dl(text: &str, at: usize) -> Option<(usize, Kind)> {
    let before = text[floor(text, at.saturating_sub(24))..at].trim_end_matches([' ', ':', '#']).strip_suffix("DL");
    let of_state = || before.is_some_and(|before| before.trim_end().rsplit(char::is_whitespace).next().is_some_and(|word| is_state(word) || is_states_name(word)));
    shapes::license_with_letter(text, at).or_else(|| shapes::license(text, at).filter(|&end| of_state() && !shapes::is_counted(&text[end..]))).map(|end| (end, Kind::License))
}

/// The label of two numbers ([`super::pair`]), and of none by itself.
fn none(_: &str, _: usize) -> Option<(usize, Kind)> {
    None
}

fn patient(text: &str, at: usize) -> Option<(usize, Kind)> {
    shapes::health_insured(text, at).or_else(|| shapes::member(text, at)).map(|end| (end, Kind::Record))
}

/// A reader of one shape, and what it reads.
macro_rules! readers {
    ($($name:ident = $shape:ident, $kind:ident;)*) => {
        $(fn $name(text: &str, at: usize) -> Option<(usize, Kind)> {
            shapes::$shape(text, at).map(|end| (end, Kind::$kind))
        })*
    };
}

readers! {
    employer = employer_only, TaxId;
    account = account, Account;
    routing = routing, Routing;
    sort_code = sort_code, Routing;
    printed_sort_code = printed_sort_code, Routing;
    bsb = bsb, Routing;
    bankleitzahl = bankleitzahl, Routing;
    passport = passport, Passport;
    license = license, License;
    birth = birth_date, Birth;
    record = record, Record;
    member = member, Record;
    medicaid = medicaid, Record;
    medicare = medicare, Record;
    health_card = health_card, Record;
    nhs = nhs, Record;
    nino = nino, NationalId;
    sin = sin, NationalId;
    tfn = tfn, TaxId;
    steuer_id = steuer_id, TaxId;
    steuernummer = steuernummer, TaxId;
    nir = nir, NationalId;
    nuss = nuss, NationalId;
    dni = dni, NationalId;
    cpf = cpf, NationalId;
    aadhaar = aadhaar, NationalId;
    pan = pan, TaxId;
    bsn = bsn, NationalId;
    pesel = pesel, NationalId;
    pps = pps, NationalId;
    nordic = nordic, NationalId;
    cpr = cpr, NationalId;
    hetu = hetu, NationalId;
    china = china, NationalId;
    korea = korea, NationalId;
    nric = nric, NationalId;
    south_africa = south_africa, NationalId;
    rut = rut, NationalId;
    turkey = turkey, NationalId;
    identity = identity, NationalId;
    phone = phone, Phone;
    called = called, Phone;
    card = card, Card;
}

use Number::{Bank, Call, CallTo, Free, Needed, NotId, Said};

/// Each label: its words, the reader of its number, what must stand between the two, and whether it counts only where it
/// is written as a name (`EIN`, `"ein"`, not "ein"). The first word is the one looked for, or the one after a `*`; one
/// that starts with a `=` is a single piece, spaces and all.
const PHRASES: &[(&str, Read, Number, bool)] = &[
    // United States
    ("ssn", ssn, Free, false),
    ("s.s.n", ssn, Free, false),
    ("=ss#", ssn, Said, false),
    ("=ss #", ssn, Said, false),
    ("=ss number", ssn, Said, false),
    ("=ss no", ssn, Said, false),
    ("social security", ssn, Free, false),
    ("social", ssn, Free, false),
    ("soc sec", ssn, Free, false),
    ("seguro social", ssn, Free, false),
    ("itin", itin, Free, false),
    ("taxpayer identification", tax, Free, false),
    ("taxpayer id", tax, Said, false),
    ("tax identification", tax, Free, false),
    ("tax id", tax, Said, false),
    ("tin", tax, Free, true),
    ("ein", employer, Free, true),
    ("fein", employer, Free, true),
    ("employer identification", employer, Free, false),
    ("employer id", employer, Said, false),
    // Banks
    ("routing", routing, Free, false),
    ("aba", routing, Free, true),
    ("rtn", routing, Free, true),
    ("sort code", sort_code, Free, false),
    ("bsb", bsb, Free, false),
    ("bankleitzahl", bankleitzahl, Free, false),
    ("blz", bankleitzahl, Free, false),
    ("direct deposit", none, Free, false),
    ("account", account, Bank, false),
    ("acct", account, Bank, false),
    ("acc", account, Bank, false),
    ("=a/c", account, Bank, false),
    ("checking", account, Bank, false),
    ("savings", account, Bank, false),
    ("=s/c", printed_sort_code, Free, false),
    ("sc", printed_sort_code, Free, true),
    ("kontonummer", account, Said, false),
    ("konto", account, NotId, false),
    ("número de *cuenta", account, Said, false),
    ("numero de *cuenta", account, Said, false),
    ("numéro de *compte", account, Said, false),
    ("numero de *compte", account, Said, false),
    ("número da *conta", account, Said, false),
    ("rekeningnummer", account, Said, false),
    // Passports
    ("passport", passport, Free, false),
    ("passeport", passport, Free, false),
    ("pasaporte", passport, Free, false),
    ("passaporto", passport, Free, false),
    ("passaporte", passport, Free, false),
    ("paspoort", passport, Free, false),
    ("paspoortnummer", passport, Said, false),
    ("reisepass", passport, Free, false),
    ("reisepassnummer", passport, Said, false),
    // Driver's licenses
    ("driver license", license, Free, false),
    ("driver licence", license, Free, false),
    ("driver lic", license, Free, false),
    ("driving licence", license, Free, false),
    ("driving license", license, Free, false),
    ("license", drivers, Needed, false),
    ("licence", drivers, Needed, false),
    ("dl", dl, Free, true),
    ("d.l", dl, Free, false),
    ("cdl", dl, Free, true),
    ("führerschein", license, Free, false),
    ("führerscheinnummer", license, Said, false),
    ("permis de *conduire", license, Free, false),
    ("licencia de *conducir", license, Free, false),
    ("permiso de *conducir", license, Free, false),
    ("patente di *guida", license, Free, false),
    ("rijbewijs", license, Free, false),
    ("rijbewijsnummer", license, Said, false),
    // Dates of birth
    ("dob", birth, Free, false),
    ("d.o.b", birth, Free, false),
    ("date of *birth", birth, Free, false),
    ("birth date", birth, Free, false),
    ("birthday", birth, Free, false),
    ("birth dt", birth, Free, false),
    ("born on", born, Free, false),
    ("born", born, Free, false),
    ("geburtsdatum", birth, Free, false),
    ("geburtstag", birth, Free, false),
    ("geboren am", born, Free, false),
    ("geboren", born, Free, false),
    ("geboren op", born, Free, false),
    ("=geb.", born, Free, false),
    ("=geb. am", born, Free, false),
    ("date de *naissance", birth, Free, false),
    ("né le", born, Free, false),
    ("née le", born, Free, false),
    ("fecha de *nacimiento", birth, Free, false),
    ("nacido el", born, Free, false),
    ("nacida el", born, Free, false),
    ("data di *nascita", birth, Free, false),
    ("nato il", born, Free, false),
    ("nata il", born, Free, false),
    ("data de *nascimento", birth, Free, false),
    ("nascido em", born, Free, false),
    ("nascida em", born, Free, false),
    ("geboortedatum", birth, Free, false),
    // Medical records and health insurance
    ("mrn", record, Free, false),
    ("medical record", record, Needed, false),
    ("=mr #", record, Said, false),
    ("=mr#", record, Said, false),
    ("med rec", record, Needed, false),
    ("chart number", record, Said, false),
    ("chart no", record, Said, false),
    ("=chart #", record, Said, false),
    ("=chart# ", record, Said, false),
    ("patient", record, Needed, false),
    ("member", member, Needed, false),
    ("subscriber", member, Needed, false),
    ("insurance", member, Needed, false),
    ("health plan", member, Needed, false),
    ("policy", member, NotId, false),
    ("medicaid", medicaid, Needed, false),
    ("health card", health_card, Free, false),
    ("medicare", medicare, Free, false),
    ("mbi", medicare, Free, true),
    ("krankenversichertennummer", patient, Said, false),
    ("versichertennummer", patient, Said, false),
    ("nhs", nhs, Free, false),
    // Other countries
    ("national insurance", nino, Free, false),
    ("nino", nino, Free, true),
    ("=ni number", nino, Said, false),
    ("=ni no", nino, Said, false),
    ("=ni_number", nino, Said, false),
    ("=ni_no", nino, Said, false),
    ("social insurance", sin, Free, false),
    ("assurance sociale", sin, Free, false),
    ("sin", sin, Free, true),
    ("tfn", tfn, Free, true),
    ("tax file", tfn, Free, false),
    ("steuer id", steuer_id, Said, false),
    ("steueridentifikationsnummer", steuer_id, Said, false),
    ("steuer identifikationsnummer", steuer_id, Said, false),
    ("steuernummer", steuernummer, Said, false),
    ("steuerliche identifikationsnummer", steuer_id, Said, false),
    ("idnr", steuer_id, Said, false),
    ("rentenversicherungsnummer", insured, Said, false),
    ("sozialversicherungsnummer", insured, Said, false),
    ("versicherungsnummer", insured, Said, false),
    ("sv nummer", insured, Said, false),
    ("svnr", insured, Said, false),
    ("nir", nir, Free, true),
    ("sécurité sociale", nir, Free, false),
    ("securite sociale", nir, Free, false),
    ("seguridad social", nuss, Free, false),
    ("identificación fiscal", nif, Free, false),
    ("identificacion fiscal", nif, Free, false),
    ("dni", dni, Free, true),
    ("nie", dni, Free, true),
    ("nif", nif, Free, true),
    ("cpf", cpf, Free, false),
    ("aadhaar", aadhaar, Free, false),
    ("aadhar", aadhaar, Free, false),
    ("pan", pan, Free, true),
    ("bsn", bsn, Free, true),
    ("burgerservicenummer", bsn, Said, false),
    ("pesel", pesel, Free, false),
    ("pps", pps, Free, true),
    ("ppsn", pps, Free, true),
    ("personnummer", nordic, Said, false),
    ("fødselsnummer", nordic, Said, false),
    ("cpr", cpr, Free, true),
    ("henkilötunnus", hetu, Said, false),
    ("hetu", hetu, Free, false),
    ("身份证号码", china, Said, false),
    ("身份证号", china, Said, false),
    ("주민등록번호", korea, Said, false),
    ("rrn", korea, Free, true),
    ("nric", nric, Free, true),
    ("=sa id", south_africa, Said, false),
    ("=south african id", south_africa, Said, false),
    ("rut", rut, Free, true),
    ("kimlik", turkey, Needed, false),
    ("tckn", turkey, Said, true),
    ("national id", identity, Said, false),
    ("national identity", identity, Needed, false),
    ("national identification", identity, Needed, false),
    ("identity card", identity, Needed, false),
    ("=id card", identity, NotId, false),
    ("personalausweisnummer", identity, Said, false),
    ("personalausweis", identity, Free, false),
    // Phone numbers, and what calls them
    ("phone", phone, Free, false),
    ("telephone", phone, Free, false),
    ("tel", phone, Free, false),
    ("fax", phone, Free, false),
    ("whatsapp", phone, Free, false),
    ("cellphone", phone, Free, false),
    ("cell phone", phone, Free, false),
    ("mobile phone", phone, Free, false),
    ("hotline", phone, Free, false),
    ("telefon", phone, Free, false),
    ("telefonnummer", phone, Free, false),
    ("telefonnr", phone, Free, false),
    ("rufnummer", phone, Free, false),
    ("handynummer", phone, Free, false),
    ("mobilnummer", phone, Free, false),
    ("téléphone", phone, Free, false),
    ("tél", phone, Free, false),
    ("teléfono", phone, Free, false),
    ("telefono", phone, Free, false),
    ("telefone", phone, Free, false),
    ("telefoon", phone, Free, false),
    ("telefoonnummer", phone, Free, false),
    ("電話番号", phone, Free, false),
    ("電話", phone, Free, false),
    ("携帯電話", phone, Free, false),
    ("携帯番号", phone, Free, false),
    ("携帯", phone, Free, false),
    ("电话", phone, Free, false),
    ("电话号码", phone, Free, false),
    ("手机", phone, Free, false),
    ("手机号", phone, Free, false),
    ("手机号码", phone, Free, false),
    ("전화번호", phone, Free, false),
    ("전화", phone, Free, false),
    ("휴대폰", phone, Free, false),
    ("=my number", called, Said, false),
    ("=contact number", called, Said, false),
    ("='s number is", called, Said, false),
    ("=’s number is", called, Said, false),
    ("=his number is", called, Said, false),
    ("=her number is", called, Said, false),
    ("=our number is", called, Said, false),
    ("=your number is", called, Said, false),
    ("=caller id", called, Said, false),
    ("contact", called, CallTo, false),
    ("ph", called, Free, false),
    ("mob", called, Free, false),
    ("mobile", called, Free, false),
    ("cell", called, Free, false),
    ("handy", called, Free, false),
    ("mobil", called, Free, false),
    ("mobiel", called, Free, false),
    ("portable", called, Free, false),
    ("móvil", called, Free, false),
    ("movil", called, Free, false),
    ("celular", called, Free, false),
    ("cellulare", called, Free, false),
    ("call", called, Call, false),
    ("ring", called, Call, false),
    ("text", called, Call, false),
    ("reach", called, Call, false),
    ("dial", called, Call, false),
    ("rufen", called, Call, false),
    ("ruf", called, Call, false),
    ("rufe", called, Call, false),
    ("anrufen", called, Call, false),
    ("erreichen", called, Call, false),
    ("erreichbar", called, Call, false),
    ("appelez", called, Call, false),
    ("appeler", called, Call, false),
    ("appelle", called, Call, false),
    ("joindre", called, Call, false),
    ("téléphonez", called, Call, false),
    ("telephonez", called, Call, false),
    ("chiama", called, Call, false),
    ("chiamare", called, Call, false),
    ("chiami", called, Call, false),
    ("chiamami", called, Call, false),
    ("chiamate", called, Call, false),
    ("llámame", called, Call, false),
    ("llamame", called, Call, false),
    ("llámenos", called, Call, false),
    ("llámeme", called, Call, false),
    ("bereikbaar", called, Call, false),
    ("llama", called, CallTo, false),
    ("llame", called, CallTo, false),
    ("llamar", called, CallTo, false),
    ("ligue", called, CallTo, false),
    ("ligar", called, CallTo, false),
    ("liga", called, CallTo, false),
    ("bel", called, CallTo, false),
    ("bellen", called, CallTo, false),
    // Cards, in a column of them
    ("card", card, Free, false),
    ("cards", card, Free, false),
    ("creditcard", card, Free, false),
    ("kreditkarte", card, Free, false),
    ("kreditkartennummer", card, Said, false),
    ("kartennummer", card, Said, false),
    ("tarjeta", card, Free, false),
];

/// Each stem with the labels it starts, the longest first.
static LABELS: Lazy<Vec<(&'static str, Vec<Label>)>> = Lazy::new(|| {
    let mut labels: Vec<(&'static str, Vec<Label>)> = Vec::new();
    for &(phrase, read, number, name) in PHRASES {
        let (before, rest) = phrase.split_once('*').unwrap_or(("", phrase));
        let mut after: Vec<&'static str> = match rest.strip_prefix('=') {
            Some(piece) => vec![piece],
            None => rest.split(' ').collect(),
        };
        let stem = after.remove(0);
        let label = Label { phrase, stem, before: before.split_whitespace().collect(), after, read, number, name };
        match labels.iter_mut().find(|(s, _)| *s == stem) {
            Some((_, of_stem)) => of_stem.push(label),
            None => labels.push((stem, vec![label])),
        }
    }
    for (_, of_stem) in &mut labels {
        of_stem.sort_by_key(|label| std::cmp::Reverse(label.phrase.len()));
    }
    labels
});

/// What is looked for: what SQL writes rows behind ([`is_rows`]), and every stem, in the order of [`LABELS`].
pub(super) static STEMS: Lazy<AhoCorasick> = Lazy::new(|| {
    let stems = ROWS.into_iter().chain(LABELS.iter().map(|(stem, _)| *stem));
    AhoCorasick::builder().ascii_case_insensitive(true).match_kind(MatchKind::LeftmostLongest).kind(Some(AhoCorasickKind::DFA)).build(stems).expect("valid stems")
});

/// What the columns and the rows of a table stand behind in SQL.
const ROWS: [&str; 2] = ["insert into ", "copy "];

pub(super) fn is_rows(stem: PatternID) -> bool {
    stem.as_usize() < ROWS.len()
}

/// The labels of the stem that a hit of [`STEMS`] is, none of [`ROWS`].
pub(super) fn labels(stem: PatternID) -> &'static [Label] {
    &LABELS[stem.as_usize() - ROWS.len()].1
}

/// Where the label ends whose stem stands at `at`, if it does stand there as words of its own; `field`: as the field of a
/// table's head, which is a name in small letters too.
pub(super) fn matches(text: &str, at: usize, label: &Label, field: bool) -> Option<usize> {
    let mut end = at + label.stem.len();
    for word in &label.after {
        let start = end + gap(&text[end..]);
        end = start + word.len();
        if !text.get(start..end)?.eq_ignore_ascii_case(word) {
            return None;
        }
    }
    let mut start = at;
    for word in label.before.iter().rev() {
        let end = text[..start].trim_end_matches([' ', '_', '-', '.', '\u{A0}']).len();
        start = end.checked_sub(word.len()).filter(|_| start - end <= 2)?;
        if !text.get(start..end)?.eq_ignore_ascii_case(word) {
            return None;
        }
    }
    let bytes = text.as_bytes();
    let first = bytes[start];
    // Languages without spaces have no words of their own to be told apart.
    if first >= 0xE3 {
        return Some(end);
    }
    // Its own word: `employeeSsn`, `employee_ssn`, but not `lessn`.
    let before = text[..start].chars().next_back();
    if first.is_ascii_alphanumeric() && before.is_some_and(|c| c.is_alphanumeric() && !(c.is_lowercase() && first.is_ascii_uppercase())) {
        return None;
    }
    // One more letter for more than one: `SSNs`.
    if text[end..].starts_with('s') && !text[end + 1..].starts_with(|c: char| c.is_lowercase()) {
        end += 1;
    }
    let after = text[end..].chars().next();
    let last = bytes[end - 1];
    // The second of several: `phone2`.
    let rest = &text[end..];
    if rest.starts_with(|c: char| c.is_ascii_digit()) && rest[1..].starts_with(['"', '\'', ':', '=', ' ']) {
        return Some(end);
    }
    // "SS#219-09-9999"
    if last.is_ascii_alphanumeric() && after.is_some_and(|c| c.is_alphanumeric() && !(c.is_ascii_uppercase() && last.is_ascii_lowercase())) {
        return None;
    }
    if label.name && !field {
        let capitals = !text[start..end].bytes().any(|b| b.is_ascii_lowercase());
        let key = matches!(after, Some('"' | '\'' | '`' | '_' | '\\' | ':' | '=')) || matches!(before, Some('_' | '"' | '\'' | '`')) || before.is_some_and(char::is_lowercase);
        if !capitals && !key {
            return None;
        }
    }
    Some(end)
}

/// What stands between two words of a name: `'s`, then a space, a dash or the like.
fn gap(rest: &str) -> usize {
    let owned = ["'s", "’s", "s", "'"].iter().find(|s| rest.starts_with(**s) && rest[s.len()..].starts_with(|c: char| matches!(c, ' ' | '_' | '-') || c.is_ascii_uppercase())).map_or(0, |s| s.len());
    let after = &rest[owned..];
    let seps = after.len() - after.trim_start_matches([' ', '_', '-', '.', '\u{A0}']).len();
    owned + if seps <= 2 { seps } else { 0 }
}

/// The word `rest` starts with, as the words of a name go: `Number` of `NumberField`.
pub(super) fn word(rest: &str) -> &str {
    let mut before = ' ';
    let end = rest.char_indices().find(|&(_, c)| {
        let ends = !c.is_alphabetic() || (before.is_lowercase() && c.is_uppercase());
        before = c;
        ends
    });
    &rest[..end.map_or(rest.len(), |(i, _)| i)]
}

/// The words that say that a number follows.
pub(super) fn is_number_word(word: &str) -> bool {
    matches!(word, "number" | "numbers" | "no" | "nos" | "num" | "nr" | "nummer" | "numero" | "número" | "numéro" | "nbr")
}

/// The states and territories of the US, as they stand before a driver's license, and countries before a passport.
pub(super) fn is_state(word: &str) -> bool {
    const STATES: &str = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC PR US UK GB";
    word.len() == 2 && STATES.split(' ').any(|state| state == word)
}

/// The last word of a state's name, as it stands before `DL`: "Oregon DL", "New York DL".
fn is_states_name(word: &str) -> bool {
    const NAMES: &str = "Alabama Alaska Arizona Arkansas California Carolina Colorado Connecticut Dakota Delaware Florida Georgia Hampshire Hawaii Idaho Illinois Indiana Iowa Island Jersey Kansas Kentucky Louisiana Maine Maryland \
                         Massachusetts Mexico Michigan Minnesota Mississippi Missouri Montana Nebraska Nevada Ohio Oklahoma Oregon Pennsylvania Tennessee Texas Utah Vermont Virginia Washington Wisconsin Wyoming York";
    NAMES.split(' ').any(|name| name == word)
}

/// Whether a phone number may stand right behind `word`: "call me at", "reach us on", "appelez le".
pub(super) fn leads_to_number(word: &str) -> bool {
    matches!(
        word,
        "at" | "on" | "under" | "to" | "via" | "back" | "now" | "today" | "me" | "us" | "free" | "number" | "no" | "is" | "unter" | "an" | "sie" | "mich" | "uns" | "au" | "le" | "al" | "el" | "il" | "op" | "naar" | "para" | "em"
            | "ao" | "pelo" | "tel" | "der"
    )
}

/// Whether `label` is a verb of much else: "text: 2125550150" is no call.
pub(super) fn is_plain_verb(label: &Label) -> bool {
    matches!(label.stem, "text" | "reach" | "bel")
}

pub(super) fn is_japanese(label: &Label) -> bool {
    label.stem == "電話"
}

/// What an insurer's card says beside the member's number.
pub(super) fn is_of_insurance(text: &str) -> bool {
    // "code coverage ABC123456789"
    let of_code = || words_of(text).any(|w| matches!(w.as_str(), "code" | "test" | "tests" | "branch" | "build"));
    words_of(text).any(|w| matches!(w.as_str(), "insurance" | "insured" | "insurer" | "subscriber" | "member" | "bcbs" | "aetna" | "cigna" | "policy" | "payer" | "copay") || w == "coverage" && !of_code())
}

/// Whether `label` names a policy or a member: "Policy: HAP-22019384", "Member 880213447 not eligible".
pub(super) fn is_insureds(label: &Label) -> bool {
    matches!(label.stem, "policy" | "member" | "subscriber")
}

/// What is said where an insurer pays, or doesn't. Members claim much else, and so do tokens ("claims").
pub(super) fn is_of_claims(text: &str) -> bool {
    words_of(text).any(|w| matches!(w.as_str(), "claim" | "claimant" | "eligible" | "ineligible" | "eligibility" | "insurance" | "insured" | "insurer" | "policyholder" | "copay" | "deductible" | "payer" | "premium"))
}

/// Whether `label` is `MR #`, which is a merge request too.
pub(super) fn is_merge_request(label: &Label) -> bool {
    label.stem.starts_with("mr ") || label.stem.starts_with("mr#")
}

/// What is said where people are treated, and not where code is merged.
pub(super) fn is_of_medicine(text: &str) -> bool {
    words_of(text).any(|w| {
        matches!(
            w.as_str(),
            "patient" | "patients" | "medical" | "medicine" | "clinic" | "clinical" | "hospital" | "mrn" | "dob" | "diagnosis" | "diagnosed" | "admitted" | "discharged" | "doctor" | "physician" | "nurse" | "surgery" | "pharmacy"
                | "prescription" | "allergies" | "medication" | "medications" | "referral"
        )
    })
}

/// Whether the text ends in the paper that a number stands on: "on application", "on the form".
pub(super) fn is_on_paper(before: &str) -> bool {
    let mut words = before[floor_back(before, 32)..].split_whitespace().rev();
    let paper = words.next().is_some_and(|w| matches!(w, "application" | "file" | "form" | "record" | "card"));
    paper && words.find(|w| !matches!(*w, "the" | "my" | "your" | "his" | "her" | "their" | "our")).is_some_and(|w| w == "on")
}

/// Where the last `len` bytes of `text` begin.
fn floor_back(text: &str, len: usize) -> usize {
    floor(text, text.len().saturating_sub(len))
}

/// Whether `label` is one that a name may stand behind, a comma, then the number: "Emergency contact: Jane Roe, …".
pub(super) fn is_contact(label: &Label) -> bool {
    label.stem == "contact"
}

/// Who answers in a chat, on the line under the question: "Customer: 7731209844".
pub(super) fn is_speaker(word: &str) -> bool {
    matches!(word, "customer" | "caller" | "user" | "client" | "patient" | "member" | "guest" | "me" | "you" | "applicant" | "visitor")
}

/// Whether the name of `label`, which ends at `end`, is written for more than one: "SSNs", "account numbers".
pub(super) fn is_plural(text: &str, label: &Label, end: usize) -> bool {
    let next = word(text[end..floor(text, end + 16)].trim_start_matches([' ', '_', '-'])).to_ascii_lowercase();
    text[..end].ends_with(['s', 'S']) && !label.phrase.ends_with('s') || matches!(next.as_str(), "numbers" | "nos")
}

pub(super) fn is_direct_deposit(label: &Label) -> bool {
    label.stem == "direct"
}

pub(super) fn begins_pair(label: &Label) -> bool {
    is_part_of_pair(label.stem)
}

/// What two of make a label for two numbers: "routing and account".
pub(super) fn is_part_of_pair(word: &str) -> bool {
    matches!(word, "routing" | "aba" | "rtn" | "account" | "acct" | "sort")
}

/// India's postal code is a "PIN" too: six digits, a place of India near it.
pub(super) fn is_place_in_india(text: &str) -> bool {
    words_of(text).any(|w| {
        matches!(
            w.as_str(),
            "india" | "andhra" | "assam" | "bihar" | "chhattisgarh" | "goa" | "gujarat" | "haryana" | "himachal" | "jharkhand" | "karnataka" | "kerala" | "madhya" | "maharashtra" | "odisha" | "punjab" | "rajasthan" | "tamil"
                | "telangana" | "uttar" | "uttarakhand" | "bengal" | "delhi" | "bengaluru" | "bangalore" | "mumbai" | "chennai" | "hyderabad" | "kolkata" | "pune" | "ahmedabad" | "jaipur" | "lucknow"
        )
    })
}

/// "the ssn we have", "the account you provided"
pub(super) fn is_pronoun(word: &str) -> bool {
    matches!(word, "i" | "we" | "you" | "they" | "he" | "she")
}

/// Whether `label` names a Social Security number by its short name.
pub(super) fn is_ssn(label: &Label) -> bool {
    label.stem == "ssn"
}

/// The words of `text`, each word of a name by itself (`checking`, `Account`), and the name.
fn words_of(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphabetic()).filter(|name| !name.is_empty()).flat_map(|name| {
        let mut rest = name;
        let parts = std::iter::from_fn(move || {
            let word = word(rest);
            rest = &rest[word.len()..];
            (!word.is_empty()).then(|| word.to_lowercase())
        });
        let whole = (word(name).len() < name.len()).then(|| name.to_lowercase());
        parts.chain(whole)
    })
}

/// Whether one of the last three words before the number at `start` makes the account that is named before `from` a
/// cloud's or a site's: "AWS account number". Words of another sentence, field or line say nothing of it.
fn is_anothers(text: &str, from: usize, start: usize) -> bool {
    let before = &text[floor(text, from.saturating_sub(64))..from];
    let own = before.rfind(['\n', ',', '"', '{', ';', '!', '?']).map_or(before, |i| &before[i + 1..]);
    let own = own.rfind(". ").map_or(own, |i| &own[i + 2..]);
    let names = [own, &text[from..start]].into_iter().flat_map(|part| part.split(|c: char| !(c.is_alphanumeric() || c == '_')));
    // "my AWS account number is"
    let names: Vec<&str> = names.filter(|name| name.contains(char::is_alphabetic) && !crate::passwords::words::says(name)).collect();
    names.iter().rev().take(3).flat_map(|name| words_of(name)).any(|w| {
        matches!(w.as_str(), "aws" | "amazon" | "iam" | "arn" | "azure" | "gcp" | "google" | "cloud" | "github" | "twitter" | "steam" | "user" | "service" | "ledger" | "gl")
    })
}

/// A word that says that an account is one at a bank.
fn is_of_banks(word: &str) -> bool {
    matches!(
        word,
        "bank" | "banking" | "checking" | "savings" | "routing" | "rtn" | "aba" | "bsb" | "iban" | "bic" | "swift" | "sort" | "blz" | "wire" | "deposit" | "deposited" | "ach" | "payee" | "beneficiary" | "payment" | "paid" | "transfer"
            | "transferred" | "funds" | "debit" | "debited" | "credited" | "withdrawal" | "withdrawn" | "refund" | "refunded" | "payout" | "payroll" | "salary" | "overdraft" | "rent"
    )
}

/// Whether the account that is named before `from` and whose number is `text[start..end]` is one at a bank: with "number"
/// beside it, unless it is a cloud's or a site's, else with a word of banks near it.
pub(super) fn is_banks(text: &str, label: &Label, from: usize, (start, end): (usize, usize), numbered: bool) -> bool {
    const NEAR: usize = 64;
    if is_anothers(text, from, start) {
        return false;
    }
    let digits = text[start..end].bytes().filter(u8::is_ascii_digit).count();
    let between = &text[from..start];
    // "Acct 1048829"
    let short = label.stem == "acct" && digits == 7 && !between.is_empty() && between.trim_start_matches([' ', ':', '.']).is_empty() && !shapes::is_counted(&text[end..]);
    // Without "number" a short one may be anything's, and so may one that a name ends in: `your-account-1524001246087`,
    // or a day, "my account 20240115 settings".
    if numbered || digits < 8 && !short || shapes::is_date(&text[start..end]) || matches!(&text[from..start], "-" | "_" | "/") {
        return numbered;
    }
    let own = from - label.stem.len().min(from);
    let before = &text[floor(text, own.saturating_sub(NEAR))..floor(text, own)];
    let is_bank = |word: String| is_of_banks(&word);
    match label.stem {
        // Short for a bank's or a shop's account, never a cloud's. In a program `acc` is more.
        "acct" | "a/c" => true,
        // "epoch 3 acc 88014477"
        "acc" => !words_of(before).any(|w| matches!(w.as_str(), "epoch" | "loss" | "val" | "train" | "accuracy" | "step")) && !before.ends_with('_') && !text[from..start].contains(|c: char| c == '=' || c.is_ascii_digit()),
        // What one checks and saves is mostly no account.
        "checking" | "savings" => words_of(before).any(|w| matches!(w.as_str(), "account" | "acct" | "deposit" | "transfer")),
        // "my account is 880214477"; a cloud's account has twelve digits.
        _ => (digits != 12 && words_of(before).last().is_some_and(|w| is_before_an_account(&w))) || words_of(before).any(is_bank) || words_of(&text[end..floor(text, end + NEAR)]).any(is_bank),
    }
}

/// Whose account a sentence speaks of, or what one does with it.
fn is_before_an_account(word: &str) -> bool {
    matches!(
        word,
        "my" | "your" | "her" | "his" | "their" | "our" | "from" | "to" | "into" | "about" | "this" | "loan" | "joint" | "customer" | "linked" | "current" | "old" | "primary" | "close" | "closed" | "member"
    )
}

/// Whether the head of a table is a statement's, `Date,Description,Account,Amount`: an account in it, if its number is as
/// long as one, is one of a bank. `Region,Account,Balance` may be anything's.
pub(super) fn is_head_of_statement(head: &str) -> bool {
    let has = |any: &[&str]| words_of(head).any(|word| any.contains(&word.as_str()));
    has(&["amount", "balance"]) && has(&["description", "transaction", "memo", "details", "narrative", "cheque", "check"])
}

/// Whether the head of a table is one of banks' numbers, so that its `account` is one too.
pub(super) fn is_head_of_banks(head: &str) -> bool {
    words_of(head).any(|word| is_of_banks(&word))
}
