//! The detector's unit tests: the hard cases as a table, then one test per rule
//! family (N0–N6, C1–C7, X1–X6, S1–S6), languages, line classes, barriers and folding.
//!
//! Where §3.7 assumed a name's dictionary status that the built lexicon does not have, the
//! expectation follows the rule with the real data and says so (`// data:`).

use super::*;

use crate::stages_tests::cost;

/// The spans found in `text` (no barriers), as text.
fn found(text: &str) -> Vec<&str> {
    detect(text, &[]).into_iter().map(|(s, e)| &text[s..e]).collect()
}

fn none(text: &str) {
    assert_eq!(found(text), Vec::<&str>::new(), "{text:?}");
}

fn spans(text: &str, expected: &[&str]) {
    assert_eq!(found(text), expected, "{text:?}");
}

// --- §3.7 hard cases --------------------------------------------------------------------

#[test]
fn hard_case_bare_given_name_in_running_text() {
    spans("Can you email Jennifer about the launch?", &["Jennifer"]);
}

#[test]
fn hard_case_ambiguous_singles_without_context() {
    none("Will you review this?");
    none("May I ask?");
    none("Mark the box");
}

#[test]
fn hard_case_ambiguous_given_name_with_surname_is_one_match() {
    spans("Will Johnson starred in it", &["Will Johnson"]);
}

#[test]
fn hard_case_ambiguous_name_after_a_greeting_is_missed() {
    none("Hi Will, thanks");
}

#[test]
fn hard_case_ambiguous_name_after_a_honorific_takes_the_honorific() {
    spans("Mrs. Rose called", &["Mrs. Rose"]);
}

#[test]
fn hard_case_common_words_are_not_names() {
    none("Meet me at the Rose Garden");
    none("There is a Grace period of ten days.");
    none("Hope this helps");
    none("Summer sale starts now");
}

#[test]
fn hard_case_ambiguous_given_name_and_unambiguous_surname() {
    spans("I watched a film with Grace Kelly yesterday.", &["Grace Kelly"]);
}

#[test]
fn hard_case_both_parts_ambiguous_are_missed() {
    none("Bill Gates founded it.");
    none("Summer Glau starred in it.");
}

#[test]
fn hard_case_places() {
    none("I booked a flight to Paris");
    none("I live in Austin");
}

#[test]
fn hard_case_washington() {
    spans("George Washington crossed the river.", &["George Washington"]);
    none("I read The Washington Post every day.");
}

#[test]
fn hard_case_tools_and_assistants() {
    none("Ask Claude to refactor this");
    none("Hey Siri");
    none("The Jenkins pipeline failed again.");
}

#[test]
fn hard_case_eponyms() {
    none("Use Dijkstra's algorithm here.");
    none("By Bayes' theorem we get the posterior.");
    none("Apply the Kalman filter to the signal.");
}

#[test]
fn hard_case_place_names() {
    none("We met in San José last year.");
    none("She moved to St. Louis.");
    none("The train to Saint-Étienne is late.");
    none("The concert at Lincoln Center was great.");
    none("We landed at Kennedy Airport.");
}

#[test]
fn hard_case_religion_and_calendar() {
    none("Christian values matter to them.");
    none("We will ship in August.");
}

#[test]
fn hard_case_code_and_handles() {
    none("call getUserName() and read user_name");
    none("the class JaneDoe holds jane.doe as a field");
    none("ping @jdoe or see linkedin.com/in/jane-doe");
}

#[test]
fn hard_case_mail_header_with_email() {
    let text = "From: Jennifer Kowalski <jennifer@example.com>";
    let barriers = [(text.find('<').unwrap() + 1, text.len() - 1)];
    let got: Vec<&str> = detect(text, &barriers).into_iter().map(|(s, e)| &text[s..e]).collect();
    assert_eq!(got, ["Jennifer", "Kowalski"]);
}

#[test]
fn hard_case_git_trailer_german_noun_surname() {
    // German text: Müller (a German noun) is ambiguous, so the name is one match.
    spans("Bitte prüfe den Patch.\nSigned-off-by: Jürgen Müller <jm@example.org>", &["Jürgen Müller"]);
    // English text: Müller is an unambiguous surname, so the parts are separate.
    spans(
        "Please review the patch and merge it.\nSigned-off-by: Jürgen Müller <jm@example.org>",
        &["Jürgen", "Müller"],
    );
}

#[test]
fn hard_case_german() {
    spans("Sehr geehrte Frau Müller,", &["Frau Müller"]);
    spans("Ich habe mit Thomas Schmidt gesprochen", &["Thomas", "Schmidt"]);
    none("Der Müller backt Brot");
    none("Die Bahn hat Verspätung");
    spans("Jennifers Notizen", &["Jennifers"]);
}

#[test]
fn hard_case_spanish() {
    spans("Hola María José, ¿cómo estás?", &["María", "José"]);
    spans("El informe de Ana García López", &["Ana", "García", "López"]);
    none("Paz y amor para todos");
}

#[test]
fn hard_case_french() {
    spans("Bonjour Mme Dupont,", &["Dupont"]);
    spans("M. Dupont viendra demain", &["Dupont"]);
    // Amendment A2: a lone given name mid-sentence needs a cue ("avec" is none).
    spans("Appelle Pierre-Louis demain.", &["Pierre-Louis"]);
}

#[test]
fn hard_case_all_caps() {
    spans("PATIENT: JOHN SMITH", &["JOHN", "SMITH"]);
    none("PLEASE CALL MARK");
}

#[test]
fn hard_case_people_list() {
    // data: "doe" is also an English word (a deer), so Jane Doe is one match; Nakamura and Patel
    // are unambiguous surnames, so they are parts.
    spans("Attendees: Jane Doe, Nakamura Patel, Will", &["Jane Doe", "Nakamura", "Patel"]);
}

#[test]
fn hard_case_possessive() {
    spans("Jennifer's notes are in the drive.", &["Jennifer"]);
}

#[test]
fn hard_case_weak_name_labels() {
    none("- name: Setup Node");
    none("{\"name\": \"my-package\", \"version\": \"1.0.0\"}");
}

#[test]
fn hard_case_non_latin_and_lowercase_are_missed() {
    none("李明 joined the team");
    none("Владимир joined the team");
    none("jennifer smith joined the team");
}

// --- rules ------------------------------------------------------------------------------

#[test]
fn n0_place_prefixes_locatives_and_head_nouns() {
    none("She grew up in Fort Worth.");
    none("They walked down Baker Street.");
    none("He won the Nobel Prize.");
    none("We stayed near Florence for a week.");
    none("Morgan Stanley reported earnings.");
}

#[test]
fn n1_contexts_accept_unknown_names() {
    spans("Dr. Kowalski will see you now.", &["Kowalski"]);
    spans("Dr. Okonkwo will see you now.", &["Okonkwo"]);
    spans("Hi Siobhan,\nthanks for the notes.", &["Siobhan"]);
    spans("Thanks,\nZyntharia", &["Zyntharia"]);
    spans("Patient: Zyntharia Quetzal", &["Zyntharia Quetzal"]);
    spans("I asked my colleague Zyntharia about it.", &["Zyntharia"]);
}

#[test]
fn n1_ambiguous_single_only_under_a_honorific() {
    spans("Please ask Mr. Will about it.", &["Mr. Will"]);
    none("I asked my friend Will about it.");
    none("Name: Will");
}

#[test]
fn n2_given_name_then_unknown_or_dictionary_tokens() {
    spans("We hired Jennifer Xyloquist last week.", &["Jennifer Xyloquist"]);
    spans("Send it to Thomas Edison today.", &["Thomas", "Edison"]);
}

#[test]
fn n5_unknown_then_surname_not_at_sentence_start() {
    spans("We met Zyntharia Smith yesterday.", &["Zyntharia Smith"]);
    // At a sentence start N5 is off. Outside German the given name left alone by the retry
    // ("Smith" is a given name too) needs a cue mid-run; in German it does not.
    none("Zyntharia Smith met us.");
    spans("Zyntharia Smith hat uns gestern getroffen.", &["Smith"]);
}

#[test]
fn n6_single_unambiguous_given_names() {
    spans("Can you email Jennifer about the launch?", &["Jennifer"]);
    none("Jo approved it.");
    // Dev tuning (UNER and GermEval dev): a surname alone without context is too often a place,
    // a company or a word, so N6 takes given names only; surnames need a context or a full name.
    none("Nakamura approved the change.");
    spans("Dr. Nakamura approved the change.", &["Nakamura"]);
}

#[test]
fn x1_code_is_skipped_but_person_keys_are_read() {
    none("Run `Jennifer` in the shell.");
    none("```\nlet Jennifer = 1;\n```");
    spans("```json\n{\"first_name\": \"Jennifer\", \"last_name\": \"Kowalski\"}\n```", &["Jennifer", "Kowalski"]);
}

#[test]
fn x4_markup_tags_are_skipped() {
    spans("<p class=\"Jennifer\">Jennifer Kowalski</p>", &["Jennifer", "Kowalski"]);
}

#[test]
fn x6_acronyms_are_not_names() {
    none("The NASA and GDPR rules apply to JSON.");
}

#[test]
fn barriers_are_never_crossed() {
    let text = "Contact Jennifer Kowalski now";
    let at = text.find("Kowalski").unwrap();
    let got: Vec<&str> = detect(text, &[(at, at + 7)]).into_iter().map(|(s, e)| &text[s..e]).collect();
    assert_eq!(got, ["Jennifer"]);
}

#[test]
fn s1_suffixes_initials_and_particles_stay_in_the_part() {
    spans("Send it to John F. Kennedy Jr. today.", &["John", "F. Kennedy Jr."]);
    spans("Send the invitation to Juan de la Cruz today.", &["Juan", "de la Cruz"]);
}

#[test]
fn s3_spans_never_cross_lines() {
    spans("Jennifer\nKowalski Nakamura", &["Jennifer", "Kowalski", "Nakamura"]);
}

#[test]
fn spans_are_sorted_disjoint_and_on_char_boundaries() {
    let text = "Zoë Kowalski, Ñúñez García and Jürgen Müller-Lüdenscheidt met O'Brien.";
    let found = detect(text, &[]);
    for pair in found.windows(2) {
        assert!(pair[0].1 <= pair[1].0);
    }
    for (s, e) in found {
        assert!(text.is_char_boundary(s) && text.is_char_boundary(e));
    }
}

#[test]
fn folded_lookups_meet_accented_and_plain_spellings() {
    spans("Can you email Jose about it?", &["Jose"]);
    spans("Can you email José about it?", &["José"]);
}

#[test]
fn no_panics_on_odd_input() {
    for text in ["", " ", "'", "-", "O'", "Mc", "A.B.C.", "\u{301}Jennifer", "Jennifer\u{301}", "J.", "Dr.", "Hi ,"] {
        let _ = detect(text, &[]);
    }
}

#[test]
fn each_rule_decides_its_cases() {
    use Rule::*;
    assert_eq!(rules("Dr. Okonkwo will see you now."), [N1]);
    assert_eq!(rules("Hi Siobhan,"), [N1]);
    assert_eq!(rules("We hired Jennifer Xyloquist last week."), [N2]);
    assert_eq!(rules("Will Johnson starred in it"), [N3]);
    assert_eq!(rules("I met Nakamura Patel there."), [N4]);
    assert_eq!(rules("We met Zyntharia Smith yesterday."), [N5]);
    assert_eq!(rules("Jennifer approved the launch."), [N6]);
    assert_eq!(rules("Can you email Jennifer about the launch?"), [N6c]);
    assert_eq!(rules("Use Dijkstra's algorithm here."), []);
}

// --- dev tuning (after the pre-registration, 2ded8a6) -----------------------------------

#[test]
fn english_words_are_ambiguous_in_every_language() {
    // Non-English text quotes English words and names freely.
    none("Das Open-Source-Produkt heißt Wine und läuft unter Linux.");
    none("Die Royal Air Force flog die Angriffe.");
}

#[test]
fn compounds_of_common_words_stay_ambiguous() {
    none("Die Farben Schwarz-Rot-Gold wehen über dem Platz.");
    // A compound of given names is still one unambiguous name.
    spans("Appelle Pierre-Louis demain.", &["Pierre-Louis"]);
}

#[test]
fn german_compound_ellipsis_is_not_a_name() {
    none("Die Lenk- und Ruhezeiten wurden neu geregelt.");
}

#[test]
fn inflected_german_nouns_are_ambiguous() {
    none("Die Kinder spielen draußen im Garten.");
    none("Er war zwei Tage in Berlin.");
}

#[test]
fn an_eponym_after_its_head_noun_is_not_a_name() {
    none("Usa el algoritmo de Dijkstra para el camino más corto.");
    none("Applique un filtre de Kalman aux mesures.");
    none("Nach dem Satz von Bayes ist das klar.");
    none("We applied the theorem of Pythagoras.");
}

#[test]
fn more_places_institutions_and_holidays() {
    none("Er wohnt in der Via Roma in San Remo.");
    none("Sie zog nach Rhode Island.");
    none("Das Jones House wurde 1857 gebaut.");
    none("Die Messe ist in Frankfurt am Main.");
    none("Christmas Eve is a busy day.");
    none("Die Börse in Hong Kong schloss fester.");
    none("The International Council met in Geneva.");
}

#[test]
fn a_lone_name_takes_no_particle_and_regnal_numbers_stay() {
    spans("Se desarrolló en la Francia de Luis XIV el ballet de corte.", &["Luis XIV"]);
}

#[test]
fn organisations_by_phrase_club_prefix_or_publisher() {
    none("Die Dow Jones Sustainability Indexes sind gefallen.");
    none("Der FC Carl Zeiss Jena spielt heute.");
    none("Erschienen im Hirzel Verlag, Stuttgart.");
    none("Er unterrichtete am Konservatorium in Den Haag.");
    none("The Hubble Space Telescope took the photo.");
}

#[test]
fn noble_titles_are_honorifics() {
    none("Der Earl übernahm das Kommando.");
    spans("The Earl of Totnes met Lady Featherstonehaugh.", &["Featherstonehaugh"]);
}

#[test]
fn gods_planets_months_and_greetings_in_other_scripts() {
    none("entre ellos los dioses Odín, Thor, Týr, Freyr, Heimdall y Loki.");
    none("Sin embargo, Marte no tiene un núcleo de hierro líquido.");
    none("Currently, as of March 2023, smaller models can run locally.");
    none("Xin chào");
    none("Creo que instalaré Linux en Dual Boot.");
}

#[test]
fn names_inside_a_quoted_title_are_not_reported() {
    none("Shakespeare's tragedy “Romeo and Juliet” is set in Verona.");
    none("Write an essay about \"Harry Potter and the Philosopher's Stone\" for school.");
    // A quoted name alone is still a name.
    spans("She signed it \"Jennifer Kowalski\" by hand.", &["Jennifer", "Kowalski"]);
}

#[test]
fn coach_is_not_a_honorific() {
    none("2) Coach Malibu");
}

#[test]
fn german_full_name_after_von() {
    spans("Bitte prüf den Pull Request von Anna Lange vor dem Mittagessen.", &["Anna Lange"]);
}

// --- tightening round (2026-10-05, un-frozen from d56196f) ---------------------------------

#[test]
fn a_word_capitalised_by_its_sentence_start_is_ambiguous_there() {
    // "frank" (English adjective; 8.7% of its Ngram uses are lowercase, under W_en's 10%) and
    // "marguerite" (French noun, daisy; 1.9%) are everyday words: at a sentence start their
    // capital is no evidence of a name (S_l flags).
    none("Frank feedback is always welcome here.");
    none("Marguerite est le nom d'une fleur des champs.");
    none("Jack the car up before you change the tyre.");
    none("- Frank feedback first, then the fixes.");
    none("Note: Frank feedback helps.");
    // Lookalikes: mid-sentence the capital is evidence again; a surname, a strong context or
    // a later mention still find the name; a given name without a word sense is unaffected.
    spans("We asked Frank for feedback.", &["Frank"]);
    spans("Hier, j'ai appelé Marguerite au sujet du marché.", &["Marguerite"]);
    spans("Frank Miller wrote it.", &["Frank", "Miller"]);
    spans("From: Frank", &["Frank"]);
    spans("Hi Frank,", &["Frank"]);
    spans("Thanks,\nFrank", &["Frank"]);
    spans("Jennifer approved it.", &["Jennifer"]);
    // A bare word opening a sentence takes no possessive: "Frank's" is a name.
    spans("Frank's notes are here.", &["Frank"]);
    spans("Marguerite Duras a écrit L'Amant.", &["Marguerite Duras"]);
    // The flags are per language: "marguerite" is no everyday word in English text.
    spans("Marguerite approved the change.", &["Marguerite"]);
}


#[test]
fn a_long_list_of_names_is_linear() {
    // One line of 20,000 comma-separated names (a CSV export pasted as one line): the list
    // context (C7) is judged per list, not per item (it was quadratic).
    let names = ["Jennifer Kowalski", "Thomas Schmidt", "Zyntharia", "María García", "Will"];
    let list = |n: usize| (0..n).map(|i| names[i % names.len()]).collect::<Vec<_>>().join(", ");
    assert!(detect(&list(20_000), &[]).len() > 20_000);
    let ratio = growth_between(&list(1_000), &list(20_000));
    assert!(ratio < LINEAR, "1,000 -> 20,000 names: {ratio:.1}x");
}

// --- cue round (decided 2026-10-05: precision first; amendment A2) -------------------------

#[test]
fn a_lone_given_name_mid_sentence_needs_a_cue() {
    // A cue: a communication or addressing verb right before, possibly through "to"/"a"/"à".
    spans("Can you email Jennifer about the launch?", &["Jennifer"]);
    spans("Please ask Jennifer before Friday.", &["Jennifer"]);
    spans("I will tell Jennifer tomorrow.", &["Jennifer"]);
    spans("Could you send it to Jennifer today?", &["Jennifer"]);
    spans("Kannst du bitte Felix fragen? Sag Wolfgang, dass der Server läuft.", &["Felix", "Wolfgang"]);
    spans("Por favor, pregúntale a Javier si el informe está listo.", &["Javier"]);
    spans("Thanks to Jason, the release went out on time.", &["Jason"]);
    // A verb right after it, a possessive, a code comment's owner.
    spans("When we met, Jennifer told us the plan.", &["Jennifer"]);
    spans("I read Jennifer's notes yesterday.", &["Jennifer"]);
    spans("// TODO(Jennifer): remove this workaround", &["Jennifer"]);
    spans("Dis à Inès que le serveur fonctionne.", &["Inès"]);
    // No cue: the name is not reported alone mid-sentence (a recall cost, decided 2026-10-05).
    none("I think Jennifer is right about this.");
    none("We stayed at the Jennifer for a week.");
    none("The review by Jennifer was short.");
    none("Rendez-vous avec Pierre-Louis demain");
    // Bare prepositions are no cue (dev: "to" was right 2, wrong 1 on UNER).
    none("I sent the slides to the team and to Jennifer.");
}

#[test]
fn the_cue_rule_leaves_other_contexts_alone() {
    // Sentence starts, full names, titles, greetings, sign-offs, labels and lists are unchanged.
    spans("Jennifer approved it.", &["Jennifer"]);
    spans("We hired Jennifer Xyloquist last week.", &["Jennifer Xyloquist"]);
    spans("I spoke with Dr. Nakamura yesterday.", &["Nakamura"]);
    spans("Hi Jennifer,", &["Jennifer"]);
    spans("Thanks,\nJennifer", &["Jennifer"]);
    spans("Reviewer: Jennifer", &["Jennifer"]);
    spans("I met with Jennifer, Thomas and Sophie.", &["Jennifer", "Thomas", "Sophie"]);
    spans("I asked my colleague Jennifer about it.", &["Jennifer"]);
    // A regnal number or suffix makes it more than a lone given name.
    spans("Se desarrolló en la Francia de Luis XIV el ballet de corte.", &["Luis XIV"]);
}

#[test]
fn given_names_that_name_small_divisions_are_names() {
    // "Michael" and "Paul" were PLACE (Isle of Man, Cabo Verde divisions): never found alone.
    spans("Michael approved the change.", &["Michael"]);
    spans("Please ask Paul about it.", &["Paul"]);
    none("German engineers built it.");
    none("The International Council met in Geneva.");
}

// --- 2026-10-05 ---------------------------------------------------------------------

/// The bound on [`growth`]: 4× linear (~20×) and 5× below quadratic (~400×).
const LINEAR: f64 = 80.0;

/// The processor time of `detect` on a 10 KB and a 200 KB input of one shape: [`growth_from`] 10 KB.
fn growth(make: impl Fn(usize) -> String) -> f64 {
    growth_from(10_000, make)
}

/// The processor time of `detect` on an input of `small` bytes and one 20× as long, of one shape. On
/// the clock the linearity tests failed three times on a busy computer (81×, 84.5× and 91.5×
/// against 80). Debug builds: linear grows ~20×, quadratic ~400×.
fn growth_from(small: usize, make: impl Fn(usize) -> String) -> f64 {
    growth_between(&make(small), &make(small * 20))
}

fn growth_between(small: &str, large: &str) -> f64 {
    cost::growth(LINEAR, || drop(detect(small, &[])), || drop(detect(large, &[])))
}

#[test]
fn a_long_csv_row_is_linear() {
    // A person-column header, then one row whose second cell holds many short runs (it was
    // quadratic: the column was counted from the line start for every run). That count is cheap
    // per byte, so it shows only on longer rows: with it back, 64× from 10 KB and 143× from
    // 40 KB (linear: 21×, measured 2026-10-08).
    let ratio = growth_from(40_000, |n| {
        let mut text = String::from("author,notes\nJennifer Kowalski,");
        while text.len() < n {
            text.push_str("Qz; ");
        }
        text
    });
    assert!(ratio < LINEAR, "40 KB -> 800 KB: {ratio:.1}x");
}

#[test]
fn unclosed_tags_are_linear() {
    // `<a` with no `>` after it (each `<` searched the rest of the line).
    let ratio = growth(|n| {
        let mut text = String::from("Jennifer ");
        while text.len() < n {
            text.push_str("<a");
        }
        text
    });
    assert!(ratio < LINEAR, "10 KB -> 200 KB: {ratio:.1}x");
}

#[test]
fn an_unclosed_tag_leaves_the_rest_of_the_line_alone() {
    // No `>` after the `<`: no tag, so the names after it are read as before.
    spans("Use a < b; ask Jennifer about it.", &["Jennifer"]);
    spans("<a Jennifer Kowalski", &["Jennifer", "Kowalski"]);
    spans("<p class=\"Jennifer\">Jennifer Kowalski</p> <b", &["Jennifer", "Kowalski"]);
}

#[test]
fn review_cue_rule_is_not_bypassed_by_a_capitalised_word_before() {
    none("Maybe Jennifer is right about this.");
    none("Yesterday Jennifer said it is fine.");
    none("Using Ansible Grafana Victor dashboards.");
}

#[test]
fn review_possessive_eponyms_with_a_technical_head_noun_are_not_names() {
    none("We used Floyd's algorithm for all pairs.");
    none("We expand f with Taylor's theorem first.");
    none("Then run Gordon's test on the residuals.");
    none("Russell's paradox breaks naive set theory.");
}

#[test]
fn review_a_label_covers_its_own_value_only() {
    none("{\"author\":\"x\",\"city\":\"Florence\",\"country\":\"Jordan\"}");
    none("{\"name\":\"x\",\"tags\":[\"Florence\",\"Victor\",\"Austin\"]}");
}

#[test]
fn each_key_on_a_line_decides_its_own_value() {
    // A person key still holds its own value, wherever it is on the line.
    spans("{\"author\":\"Jennifer Xyloquist\",\"city\":\"x\"}", &["Jennifer Xyloquist"]);
    spans("{\"name\":\"my-app\",\"author\":\"Zyntharia Quetzal\"}", &["Zyntharia Quetzal"]);
    spans("{\"first_name\": \"Jennifer\", \"last_name\": \"Kowalski\"}", &["Jennifer", "Kowalski"]);
    spans("Author: Zyntharia Quetzal; Notes: the Florence team approved", &["Zyntharia Quetzal"]);
    // A value ends at its separator or at the next key, and a key inside a quoted value is text.
    spans("Author: Zyntharia, Status: done by Florence", &["Zyntharia"]);
    spans("{\"title\": \"From: Quetzal\", \"author\": \"Zyntharia\"}", &["Zyntharia"]);
    // A free-text value runs to the end of the line: lists of people, "Last, First".
    spans("Attendees: Jane Doe, Nakamura Patel, Will", &["Jane Doe", "Nakamura", "Patel"]);
    spans("Patient: Kowalski, Jennifer", &["Kowalski", "Jennifer"]);
    // A free-text value is the field's name or list of names: it ends at the first other word.
    spans("Author: Jennifer Kowalski wrote about Zyntharia", &["Jennifer", "Kowalski"]);
    spans("Autor : Patrick von Brunn Auf der CeBIT wird man Nvidia Fermi-Basis finden .", &["Patrick von Brunn"]);
    spans("Patient: Mr. Zyntharia Quetzal and Dr. Xyloquist", &["Zyntharia Quetzal", "Xyloquist"]);
    // Times, URLs and `::` are no keys.
    spans("Patient: Zyntharia Quetzal at 10:30, see https://example.com", &["Zyntharia Quetzal"]);
}

#[test]
fn review_a_long_line_after_a_weak_label_is_linear() {
    // A weak label's value is judged once per label, not once per run in it. The unquoted value
    // holds every run of the line (with the value read per run: 301×, measured 2026-10-08).
    for (head, unit) in [
        ("{\"name\":\"my-app\",\"items\":[", "{\"title\":\"Quarterly Report Draft\",\"owner\":\"Kevin Smith\"},"),
        ("name: ", "Kevin Smith, "),
    ] {
        let ratio = growth(|n| {
            let mut text = String::from(head);
            while text.len() < n {
                text.push_str(unit);
            }
            text
        });
        assert!(ratio < LINEAR, "{head:?}: 10 KB -> 200 KB: {ratio:.1}x");
    }
}

#[test]
fn location_fields_hold_no_names() {
    // A place field's value is a place, and a colon after a key is no sentence start.
    none("city: Austin");
    none("{\"city\": \"Florence\"}");
    none("Location: Florence");
    none("Ort: Jena; Land: Deutschland");
    none("{\"ciudad\": \"Florencia\", \"país\": \"Jordania\"}");
    none("Adresse : 12 rue Victor Hugo, Lyon");
    // A person field still holds a name, and a place field's value ends like any other.
    spans("Reviewer: Jennifer", &["Jennifer"]);
    spans("{\"author\": \"Jennifer Kowalski\", \"city\": \"Florence\"}", &["Jennifer", "Kowalski"]);
    spans("Location: Florence; Contact: Zyntharia Quetzal", &["Zyntharia Quetzal"]);
}

#[test]
fn a_colon_after_a_key_is_no_sentence_start() {
    // After `key:` the capital is the value's, not a sentence's: a lone given name needs a cue.
    none("Note: Jennifer approved the change.");
    none("Status: Florence");
    spans("Note: please ask Jennifer about it.", &["Jennifer"]);
    // A sentence start after `.`, `!`, `?` and a line start is unchanged.
    spans("It shipped. Jennifer approved the change.", &["Jennifer"]);
}

/// CI step names that hold a tool with a given name.
const STEP_NAMES: [&str; 7] = [
    "- name: Build Hugo site",
    "- name: Install Crystal",
    "- name: Compile Pascal sources",
    "- name: Run Jasmine specs",
    "- name: Start Phoenix server",
    "- name: Setup Dart",
    "- name: Lint with Ruff",
];

#[test]
fn ci_step_names_are_no_people() {
    for line in STEP_NAMES {
        none(line);
        none(&format!("jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      {line}\n        run: make\n"));
    }
    // Job and step titles under `jobs:`/`steps:` (GitHub, Drone, Woodpecker), Azure's
    // `displayName:`, and GitLab's `environment:`/`services:` names.
    none("jobs:\n  test:\n    name: Cassandra Integration\n    steps:\n      - name: Upload Phoenix Assets\n");
    none("steps:\n- task: Npm@1\n  displayName: Build Hugo Pages\n");
    none("deploy:\n  environment:\n    name: Production Phoenix\n  services:\n    - name: Cassandra\n");
    // A weak label's value must be names only: dictionary names, the whole value.
    spans("- name: Jane Doe", &["Jane Doe"]);
    spans("name: Jürgen Müller", &["Jürgen Müller"]);
    spans("name: Kowalski, Jennifer", &["Kowalski", "Jennifer"]);
    none("name: Build Kevin");
    // Outside a CI section the YAML is not special.
    spans("Author: Jennifer Kowalski", &["Jennifer", "Kowalski"]);
}

#[test]
fn a_span_never_swallows_a_verb() {
    // "Notify Kevin" covers "Kevin" at most: capitalised imperative verbs are no
    // name tokens.
    for text in ["- name: Notify Kevin", "Notify Kevin", "Reviewer: Notify Kevin", "Hi team,\nEmail Kevin"] {
        let got = found(text);
        assert!(got.iter().all(|s| *s == "Kevin"), "{text:?}: {got:?}");
    }
    spans("Reviewer: Notify Kevin", &["Kevin"]);
    none("Please Deploy Smith Cluster today.");
    // A verb that is also a name stays a name ("Ping", "Sage").
    spans("We hired Sage Kowalski last week.", &["Sage Kowalski"]);
}

#[test]
fn tools_and_languages_with_given_names_are_ambiguous() {
    none("Hugo builds the site in a second.");
    none("Pascal compiles quickly.");
    none("Jasmine runs the specs.");
    none("Cassandra stores the events.");
    none("Ruff flagged two imports.");
    // In a full name they are still names.
    spans("Les Misérables est de Victor Hugo.", &["Victor Hugo"]);
    spans("Blaise Pascal wrote the Pensées.", &["Blaise Pascal"]);
}

#[test]
fn eponyms_with_given_names_and_a_possessive_are_not_names() {
    // The eponym guard (a technical head noun) runs before the possessive cue.
    none("Laurent's theorem and Morgan's laws hold here.");
    none("Floyd's cycle detection uses two pointers.");
    none("Graham's scan finds the convex hull.");
    none("Pascal's triangle has binomial coefficients.");
    none("Addison's disease is rare.");
    none("Conway's law applies to this team.");
    none("Murphy's law struck again.");
    none("Simpson's rule integrates the curve.");
    none("Occam's razor favours the simpler model.");
    none("Nach Floyds Algorithmus ist das klar.");
    none("Le théorème de Taylor donne l'approximation.");
    // A non-technical head noun keeps the possessive a person's; the lowercase-only nouns keep
    // the surname that is the same word a name.
    spans("I read Jennifer's notes yesterday.", &["Jennifer"]);
    spans("Jennifer's house is near the station.", &["Jennifer"]);
    spans("Jude Law starred in it.", &["Jude Law"]);
}

#[test]
fn the_cue_rule_holds_for_a_name_left_alone_by_a_retry() {
    // A run that fails whole ("Maybe Jennifer") is retried token by token; outside
    // German the given name alone still needs its cue.
    none("Today Kevin pushed the fix.");
    none("Quizás Jennifer tiene razón.");
    spans("Thanks Kevin!", &["Kevin"]);
    spans("Yesterday I asked Jennifer about it.", &["Jennifer"]);
    // German keeps the bypass (precision first: its precision is high and the bypass
    // carries its recall, "Trainer Felix").
    spans("Am Samstag hat Trainer Felix die Aufstellung bekannt gegeben.", &["Felix"]);
}

#[test]
fn ai_assistants_and_agents_are_not_people() {
    // Developer assistants and agents with given names (TECH) or brand names (STOP).
    for agent in ["Devin", "Cody", "Jules", "Gemma", "Cline", "Sora", "Grok", "Kimi", "Qwen", "Aider", "Cursor", "Windsurf", "Junie"] {
        none(&format!("Ask {agent} to fix the failing test."));
        none(&format!("{agent} wrote the patch in a minute."));
        none(&format!("Hi {agent}, please refactor this module."));
    }
    none("Use Gemini or Claude for the summary.");
    // In a full name they are still names.
    spans("Jules Verne wrote it.", &["Jules Verne"]);
    spans("We met Gemma Kowalski yesterday.", &["Gemma Kowalski"]);
}

#[test]
fn troy_opening_a_sentence_is_ambiguous_again() {
    // Review (second reading of the -S_l overrides): "Troy fell…" opening a sentence is often the
    // city, so troy keeps its S_en flag.
    none("Troy fell after ten years of siege.");
    spans("Please ask Troy about the release.", &["Troy"]);
    spans("Troy Kowalski approved it.", &["Troy", "Kowalski"]);
}

#[cfg(feature = "eval")]
#[test]
fn the_eval_class_keeps_a_names_own_final_s() {
    // "Linus" once lost its "s" and read as unknown in the evaluation's rule table.
    assert_eq!(class_name("Linus", EN), "G2");
    assert_eq!(class_name("Jennifer's", EN), "G1");
    assert_eq!(class_name("Jennifer’", EN), "G1");
}

#[test]
fn a_long_line_of_unquoted_key_value_pairs_is_linear() {
    // Each unquoted value looks for its end only up to the next key (it scanned to the line's end).
    let ratio = growth(|n| {
        let mut text = String::from("Jennifer ");
        while text.len() < n {
            text.push_str("k: v w ");
        }
        text
    });
    assert!(ratio < LINEAR, "10 KB -> 200 KB: {ratio:.1}x");
}

#[test]
fn a_line_of_many_field_labels_is_linear() {
    // Each label's key words were looked for among all the line's tokens.
    for unit in ["author: Kevin Smith; ", "city: Florence; ", "a: b: Kevin: "] {
        let ratio = growth(|n: usize| unit.repeat(n / unit.len() + 1));
        assert!(ratio < LINEAR, "{unit:?}: 10 KB -> 200 KB: {ratio:.1}x");
    }
}

// --- second look (2026-10-06, after the final measurement; amendment A5) -------------------

/// Second look, fix 1: after Herr, Frau or Fräulein a title or role is no name, even
/// when it is also a surname ("Herr Herzog": a miss we accept). A surname that is also a
/// common noun stays a person ("Frau Koch").
#[test]
fn a_title_after_herr_or_frau_is_no_name() {
    none("Das war der gute Herr Landrat, und er ist nicht mehr da.");
    none("Nun, Herr Prokurist, Sie sehen, ich bin nicht starrköpfig.");
    none("Denn wie Ihr Herr Gemahl ist, das weiß ich.");
    none("»Also in vierundzwanzig Stunden, Herr Doktor«, sagte er und ging.");
    none("Ich habe in Jena studiert, Herr Polizeikommissarius, und das ist wahr.");
    none("Das mußte der Herr Gerichtspräsident gewesen sein, und sie wusste es.");
    none("Da sagte er: Herr Herzog, habt Ihr unsern Arm schon versucht?");
    none("Und die Frau Senatorin hatte in heiterem Tone gesprochen.");
    // A title before a name passes its honorific on.
    spans("Und die Frau Senatorin Möllendorpf hatte gelacht.", &["Möllendorpf"]);
    // A surname that is also a common noun stays a person.
    spans("Sehr geehrte Frau Koch,", &["Frau Koch"]);
    spans("Gestern hat Herr Müller wieder angerufen.", &["Herr Müller"]);
    // A title that is no name never extends one ("Dietrich Rat": Rat is advice here).
    spans("Auch dafür wußte Herr Dietrich Rat.", &["Herr Dietrich"]);
}

/// Second look, fix 2: a capitalised common noun after a German name, a genitive name
/// included, never extends the span; a German article is no particle; a sentence adverb or a
/// one-letter conjunction never starts a name.
#[test]
fn a_noun_after_a_german_name_never_extends_it() {
    // A genitive name ends its run: the noun after it is no surname.
    for text in [
        "Die Mutter verstummte an der Tür vor Gregors Zimmer.",
        "Dann nahm sie Heidis Hand und hielt sie fest.",
        "Für seine und Hannos Person hatte er den Brauch eingeführt.",
        "Der Vogel pickte nach Elisabeths Finger, und sie lachte.",
    ] {
        assert!(found(text).iter().all(|s| !s.contains(' ')), "{text:?}: {:?}", found(text));
    }
    spans("Als er unter Frau Elkes Pflege wieder erstanden war, lachte er.", &["Elkes"]);
    // The name itself stays as before (German retries need no cue): only the noun leaves.
    spans("Er stieg die Leiter hinauf und trat an Heidis Lager heran.", &["Heidis"]);
    spans("Da setzte sie es sich in den Kopf, Gregor das Kriechen zu erleichtern.", &["Gregor"]);
    // A regnal number stays with a genitive name; "Daß" is a conjunction, no genitive of "Das".
    spans("Das ist das Grab Ottos II. und seiner Frau.", &["Ottos II."]);
    spans("Was denn? Daß Erich seit einem Monat den Hof hat, weißt du nicht?", &["Erich"]);
    // A German article is no name particle.
    let text = "Da brach dem Ulrich das Herz, und er wischte sich die Tränen ab.";
    assert!(found(text).iter().all(|s| !s.contains("das")), "{text:?}: {:?}", found(text));
    // A sentence adverb never starts a name.
    // The name after it opens the sentence still.
    spans("Da Reinhard wider seine Gewohnheit nicht antwortete, so wandte sie sich um.", &["Reinhard"]);
    none("Nein, solche gibt es hier nicht. Aber wie kam denn das?");
    // A one-letter conjunction opening a Spanish sentence is no initial.
    spans("¿Por qué no seguirla a Madrid? Y Álvaro me contestó muy triste.", &["Álvaro"]);
}

/// Second look, fix 3: a month name, old forms included ("Junius", "Julius",
/// "Augustus"), is no name in a date: after a day number ("am 8. Julius", "the 4th of August"),
/// before a number ("Julius 1848", "August 5") or after Anfang, Mitte or Ende.
#[test]
fn a_month_name_in_a_date_is_no_name() {
    none("Am 21. Junius ging ich zu ihr, und ich lebe so glückliche Tage.");
    none("Am 8. Julius war er wieder da, und es ist gut.");
    none("In der Nacht zum 1. Julius schlief er nicht.");
    none("Julius 1848 begann der Krieg, und das ist bekannt.");
    none("Augustus 1771. Ich bin wieder da.");
    none("Es war den 8ten Julius, und ich war in der Stadt.");
    none("Mitte Junius war die Ernte vorbei.");
    // Outside a date the name stays.
    spans("Julius Caesar crossed the Rubicon in 49 BC.", &["Julius", "Caesar"]);
    spans("Sag Julius, dass der Server läuft.", &["Julius"]);
    spans("Julius kam am 8. Mai zurück, und er war froh.", &["Julius"]);
}

/// Second look, fix 4: a span never takes the period that ends its sentence (a regnal
/// number keeps it only while the sentence goes on), and nothing after that period joins it; an
/// exclamation or a holiday is no person ("Noël!", the feast of San Juan across a line break).
#[test]
fn a_span_ends_before_its_sentence_ends_and_holidays_are_no_names() {
    spans("C'était la chandelle de Louis XI.", &["Louis XI"]);
    spans("Leur bisaïeul vivait sous Henri IV. Si le prince le savait, il riait.", &["Henri IV"]);
    spans("C'était la chandelle de Louis XI.\nLe roi Louis XI était en effet à Paris.", &["Louis XI", "Louis XI"]);
    // The sentence goes on: the period is the ordinal's.
    spans("Ludwig XIV. war König von Frankreich.", &["Ludwig XIV."]);
    spans("Das ist das Grab Ottos II. und seiner Frau.", &["Ottos II."]);
    // An abbreviation keeps its period.
    spans("John Smith Jr. signed it yesterday.", &["John", "Smith Jr."]);
    // Noël is Christmas in French text; a full name stays.
    none("--Noël! Noël! cria le peuple.");
    spans("Noël Dupont a écrit une pièce pour le théâtre.", &["Noël Dupont"]);
    spans("Noël Coward wrote the play.", &["Noël Coward"]);
    spans("Ask Noel about the release.", &["Noel"]);
    // A place prefix at the end of the line before still makes a place or a feast.
    none("Que la noche de la velada de San\nJuan estuviste con ella en dulces coloquios.");
}

/// Second look, fix 5: well-known works, franchises, organisations, brands, methods,
/// holidays and places that hold a name are no person (the Wikidata entity phrases,
/// `data/names/phrases.tsv`). "Harry Potter" as a franchise hides the character too: the accepted
/// precision-first trade. A real person's name stays a name.
#[test]
fn entity_phrases_are_no_names() {
    none("Can you summarise the first Harry Potter book for me?");
    none("Tell me about Carnegie Mellon's robotics program.");
    none("¿Crees que Aston Martin cumple actualmente con esas condiciones?");
    none("¿Qué significado tiene la canción Money del grupo Pink Floyd?");
    none("It is ideal for Valentine's Day and birthdays.");
    none("Por favor, escribe una descripción de la ciudad de Nueva York.");
    none("Tell me about Doctor Who please!");
    // A continent; an eponymous optimiser (small hand additions of the same round).
    none("Mox launched Asia's first numberless bank card last year.");
    none("Use the Adam Optimizer with a small learning rate.");
    spans("Asia Smith called the office yesterday.", &["Asia Smith"]);
    // The cost: with a surname that is no unambiguous dictionary name, "Asia" is missed.
    none("Asia Argento starred in the film.");
    // A phrase right after a name is part of a longer name ("Robert Calvin Klein").
    none("Calvin Klein released a new perfume.");
    let text = "Robert Calvin Klein signed the lease yesterday.";
    assert!(found(text).iter().any(|s| s.contains("Klein")), "{text:?}: {:?}", found(text));
    // Real people keep their names.
    spans("Steve Jobs founded the company in a garage.", &["Steve Jobs"]);
    spans("I read the biography of Martin Luther King yesterday.", &["Martin Luther King"]);
}

// --- second-look fixes (2026-10-06) -------------------------------------------------------

/// The entity phrases never hide a real person. Humans named after someone came back as
/// "eponyms" and their aliases became phrases; each of these is a name again, as in v1.
#[test]
fn entity_phrases_never_hide_a_real_person() {
    spans("J. Adams signed the lease for flat 4.", &["J. Adams"]);
    spans("President Bush met the press.", &["President Bush"]);
    spans("Yesterday King Charles III opened the session.", &["King Charles III"]);
    spans("Catherine II ruled Russia.", &["Catherine II"]);
    spans("Isabel II reinó en España.", &["Isabel II"]);
    spans("Elle a rencontré François Ier au château.", &["François Ier"]);
    spans("Ms Suu Kyi spoke.", &["Suu Kyi"]);
    // The works and brands of the round stay phrases.
    none("Can you summarise the first Harry Potter book for me?");
    none("¿Crees que Aston Martin cumple actualmente con esas condiciones?");
}

/// A phrase never crosses a sentence end. A period is skipped only after a word of at
/// most two letters, a honorific or a suffix ("St.", "Dr.", "Jr.", "U.S.").
#[test]
fn a_phrase_never_crosses_a_sentence_end() {
    spans("Please email Tom. Jerry is away.", &["Tom", "Jerry"]);
    spans("I asked Tom. Jerry said no.", &["Jerry"]);
    none("We watched Tom and Jerry all afternoon.");
}

/// A German sentence adverb is no name only where it opens a sentence; mid-sentence a
/// capitalised one is a name ("Weil", "Schon", "Solange") and the name stays whole.
#[test]
fn a_german_adverb_is_a_name_mid_sentence() {
    spans("Die Rede von Daniel Weil war kurz, sagte Lena Schon.", &["Daniel Weil", "Lena Schon"]);
    spans("Ich habe mit Simone Weil lange gesprochen.", &["Simone Weil"]);
    spans("Gestern sang Solange Knowles in Berlin.", &["Solange Knowles"]);
    // At a sentence start it is still the adverb.
    spans("Da Reinhard wider seine Gewohnheit nicht antwortete, so wandte sie sich um.", &["Reinhard"]);
    // The cost, unchanged: a name that opens a sentence with an adverb's spelling is missed.
    none("Solange Knowles singt.");
}

/// A month after a capitalised "Im", "In" or "Am" is a date ("Im Junius schrieb er").
#[test]
fn a_month_after_a_capitalised_preposition_is_a_date() {
    none("Im Junius schrieb er den langen Brief.");
    spans("Im Junius schrieb er an Augustus Meyer.", &["Augustus", "Meyer"]);
    spans("In August Schmidt we trust.", &["August Schmidt"]);
}

/// Review note: "Herrn" (the dative and accusative of "Herr") is a honorific.
#[test]
fn herrn_is_a_honorific() {
    spans("Wir haben Herrn Müller gefragt.", &["Herrn Müller"]);
    none("Wir haben Herrn Landrat gefragt.");
}
