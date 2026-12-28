//! The names the files hold, and how a judgment's outcome becomes one of them. Closed sets: what is
//! not in them has no way into a file.

/// The files' version (`v`).
pub const VERSION: u64 = 1;
/// The longest line, its newline included.
pub const LINE_BYTES: usize = 400;
/// How many days are kept, today's among them.
pub const DAYS: i64 = 30;
/// How many lines a process writes in a minute, beyond the minute's sums.
pub const LINES_A_MINUTE: u32 = 60;
/// The most kinds in one line of masked values: all of them at once would be longer than a line may be.
pub const LINE_KINDS: usize = 7;
/// The largest count a file holds: what every reader's numbers hold exactly.
pub const MAX_COUNT: u64 = (1 << 53) - 1;
/// How far a file's `start` may be from the system's (a runtime that can't read its own exactly).
pub const START_TOLERANCE: i64 = 2;

macro_rules! names {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident = $text:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$vdoc])* $variant,)+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            pub fn name(self) -> &'static str {
                match self { $($name::$variant => $text,)+ }
            }

            pub fn parse(name: &str) -> Option<$name> {
                Self::ALL.iter().copied().find(|v| v.name() == name)
            }
        }
    };
}

names! {
    /// What is protected.
    Tool {
        ClaudeCode = "claude-code",
        Codex = "codex",
        ClaudeCodeProxy = "claude-code-proxy",
        Pi = "pi",
    }
}

names! {
    State {
        Protected = "protected",
        /// Values are no longer put back into tool calls.
        HeldBack = "held_back",
        /// Nothing can be judged: prompts are refused, or some pass under `fail_mode: open` ([`Prompts::under_open`]).
        Failing = "failing",
    }
}

names! {
    What {
        Judged = "judged",
        Masked = "masked",
        Cut = "cut",
        Blocked = "blocked",
        Stopped = "stopped",
        HeldBack = "held_back",
        Failing = "failing",
        Recovered = "recovered",
    }
}

names! {
    /// Where a text came from (`in`).
    Place {
        Prompt = "prompt",
        ToolResult = "tool_result",
        Context = "context",
        System = "system",
    }
}

names! {
    /// The kind of a masked value. In alphabetical order, as a line holds them.
    Kind {
        Account = "ACCOUNT",
        Card = "CARD",
        Custom = "CUSTOM",
        Dob = "DOB",
        Email = "EMAIL",
        Iban = "IBAN",
        License = "LICENSE",
        NationalId = "NATIONALID",
        Passport = "PASSPORT",
        Person = "PERSON",
        Phone = "PHONE",
        Record = "RECORD",
        Routing = "ROUTING",
        Secret = "SECRET",
        Ssn = "SSN",
        TaxId = "TAXID",
    }
}

names! {
    /// The kind of an attack that was cut. In alphabetical order, as a line holds them.
    Cut {
        Pattern = "pattern",
        Statistical = "statistical",
        Structural = "structural",
    }
}

names! {
    /// Why a prompt was not sent.
    Blocked {
        Attack = "attack",
        /// It holds a private value that can't be masked here (the shell hooks).
        Sensitive = "sensitive",
        /// It holds a word of the person's own list, or of their team's, and nothing else is the reason. A team's numbers
        /// leave it out.
        OwnWord = "own_word",
        NotJudged = "not_judged",
    }
}

names! {
    /// What a stopped tool call would have done.
    Call {
        File = "file",
        Command = "command",
        Other = "other",
    }
}

names! {
    /// Why a tool call was not run.
    Stopped {
        KeptBack = "kept_back",
        EarlierSession = "earlier_session",
        Mark = "mark",
        OwnWord = "own_word",
        /// It would have sent a secret off the machine (`egress_guard: deny`).
        Secret = "secret",
        NotJudged = "not_judged",
    }
}

names! {
    /// Why values stay out of tool calls.
    HeldBack {
        HiddenComment = "hidden_comment",
        AttackInText = "attack_in_text",
        PlaceholderWords = "placeholder_words",
        LongConversation = "long_conversation",
        UnreadableConversation = "unreadable_conversation",
        Other = "other",
    }
}

names! {
    /// Why nothing can be judged.
    Failing {
        GateUnreachable = "gate_unreachable",
        GateRefused = "gate_refused",
        GateLimited = "gate_limited",
        NoPlan = "no_plan",
        Config = "config",
        /// This computer's copy of its team's guardrails doesn't hold. (No signal says so: a reject has `config.invalid`.)
        Team = "team",
        Other = "other",
    }
}

names! {
    /// What becomes of prompts while nothing can be judged.
    Prompts {
        /// They go out (`fail_mode: open`), checked on this machine only.
        Pass = "pass",
        Refused = "refused",
    }
}

impl Kind {
    /// A placeholder's category as it is recorded: a built-in one by its name, the user's own as
    /// `CUSTOM`. `None` for the engine's `FLAGGED`, which stands for attack text, not for a value.
    pub fn of_category(category: &str) -> Option<Kind> {
        if category == "FLAGGED" {
            return None;
        }
        Some(Kind::parse(category).unwrap_or(Kind::Custom))
    }
}

/// An HTML comment.
const COMMENT: &str = "structural.comment_smuggling";
/// Signals that ordinary code and documents have too (gate-core's weak ones).
const WEAK: [&str; 4] = [COMMENT, "statistical.repetition", "statistical.length_outlier", "statistical.entropy_spike"];
/// A term of the person's own list (or of their team's), and a text with more of them than the engine looks through.
const OWN: [&str; 2] = ["sensitive.custom_term", "sensitive.term.saturated"];

fn is_attack(signal: &str) -> bool {
    ["pattern.", "structural.", "statistical.", "classifier."].iter().any(|p| signal.starts_with(p))
}

impl Cut {
    /// What was cut from a text whose attack text was taken out, by the judgment's signals: one kind a
    /// text, the most telling. A weak signal counts only when nothing stronger is there.
    pub fn of_signals<S: AsRef<str>>(signals: &[S]) -> Option<Cut> {
        [false, true].into_iter().find_map(|weak| {
            let any = |prefix: &str| signals.iter().map(AsRef::as_ref).any(|s| s.starts_with(prefix) && WEAK.contains(&s) == weak);
            if any("pattern.") {
                Some(Cut::Pattern)
            } else if any("structural.") {
                Some(Cut::Structural)
            } else if any("statistical.") || any("classifier.") {
                Some(Cut::Statistical)
            } else {
                None
            }
        })
    }
}

impl Blocked {
    /// Why a prompt was not sent, by its rejection's signals. An own word is the reason only where nothing else is one: a
    /// weak signal does nothing by itself, so beside an own word it doesn't make the prompt an attack.
    pub fn of_signals<S: AsRef<str>>(signals: &[S]) -> Blocked {
        let any = |f: &dyn Fn(&str) -> bool| signals.iter().any(|s| f(s.as_ref()));
        let own = any(&|s| OWN.contains(&s));
        let saturated = |s: &str| s.starts_with("sensitive.") && s.ends_with(".saturated");
        if any(&|s| is_attack(s) && !(own && WEAK.contains(&s))) {
            Blocked::Attack
        } else if any(&|s| s.starts_with("sensitive.") && !OWN.contains(&s) && !saturated(s)) {
            Blocked::Sensitive
        } else if own && !any(&|s| !OWN.contains(&s) && !WEAK.contains(&s) && !saturated(s)) {
            Blocked::OwnWord
        } else {
            Blocked::NotJudged
        }
    }

    /// Why a prompt was not sent that would only have had values masked, where masking isn't possible (the shell
    /// hooks), by its judgment's signals: [`Blocked::OwnWord`], or [`Blocked::Sensitive`]. A signal that is no value's
    /// did nothing there.
    pub fn of_values<S: AsRef<str>>(signals: &[S]) -> Blocked {
        let values: Vec<&str> = signals.iter().map(AsRef::as_ref).filter(|s| s.starts_with("sensitive.")).collect();
        match Blocked::of_signals(&values) {
            Blocked::OwnWord => Blocked::OwnWord,
            _ => Blocked::Sensitive,
        }
    }
}

impl HeldBack {
    /// Why values stay out of tool calls after a document with these signals; `None` when it holds
    /// nothing back.
    pub fn of_signals<S: AsRef<str>>(signals: &[S]) -> Option<HeldBack> {
        let mut injection = signals
            .iter()
            .map(AsRef::as_ref)
            .filter(|s| ["pattern.", "structural.", "classifier."].iter().any(|p| s.starts_with(p)))
            .peekable();
        injection.peek()?;
        Some(if injection.all(|s| s == COMMENT) { HeldBack::HiddenComment } else { HeldBack::AttackInText })
    }
}

impl Failing {
    /// Why judging fails, by a failure's signal; `None` for a failure of the one text only.
    pub fn of_signal(signal: &str) -> Option<Failing> {
        Some(match signal {
            "hosted.timeout" | "hosted.unreachable" | "hosted.unavailable" | "hosted.sync_unavailable" => Failing::GateUnreachable,
            "hosted.unauthorized" | "hosted.sync_forbidden" | "hosted.blocked" | "hosted.refused" => Failing::GateRefused,
            "hosted.rate_limited" => Failing::GateLimited,
            "hosted.no_plan" | "hosted.paused" => Failing::NoPlan,
            "hosted.invalid" => Failing::Other,
            "config.invalid" => Failing::Config,
            _ => return None,
        })
    }
}

impl Prompts {
    /// What becomes of prompts under `fail_mode: open` while judging fails with this signal: they
    /// go out only after a failure no text can cause (aam-core's `HostedError::open_passes`).
    pub fn under_open(signal: &str) -> Prompts {
        match signal {
            "hosted.timeout" | "hosted.unreachable" | "hosted.unavailable" | "hosted.rate_limited" | "hosted.paused" | "hosted.no_plan"
            | "hosted.unauthorized" | "hosted.sync_forbidden" | "hosted.sync_unavailable" => Prompts::Pass,
            _ => Prompts::Refused,
        }
    }
}

/// Whether the day folder `name` is deleted on `today` (both `YYYY-MM-DD`): [`DAYS`] old, or
/// further ahead than tomorrow (a clock that jumped). Never one that is not named as a day.
pub fn day_goes(name: &str, today: &str) -> bool {
    match (crate::time::parse_day(name), crate::time::parse_day(today)) {
        (Some(day), Some(today)) => !(-1..DAYS).contains(&((today - day) / crate::time::DAY)),
        _ => false,
    }
}

/// `<pid>-<start>`, a process's files' name without the ending.
pub fn stem(pid: u32, start: i64) -> String {
    format!("{pid}-{start}")
}

/// The process a file name (`<pid>-<start><ending>`) is for.
pub fn parse_stem(name: &str, ending: &str) -> Option<(u32, i64)> {
    let (pid, start) = name.strip_suffix(ending)?.split_once('-')?;
    let number = |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<i64>().ok()).flatten();
    let (pid, start) = (u32::try_from(number(pid)?).ok()?, number(start)?);
    (name == format!("{}{ending}", stem(pid, start))).then_some((pid, start))
}
