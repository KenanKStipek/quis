use super::*;
use crate::{Engine, EngineConfig, Pipeline, PipelineConfig, Role};

/// Everything of quis's own that the AI reads is judged as any other text in a later request, some of it by another tool's
/// quis. No wording may make quis take its own sentence for an attack, or cut a part of it.
#[test]
fn quis_believes_its_own_sentences() {
    let pipeline = Pipeline::new(Engine::new(&EngineConfig::default()).unwrap(), PipelineConfig::default());
    let mut all: Vec<String> = [words::SAID_NO, words::NO_ANSWER, words::NOTE, words::CAME_BETWEEN, words::STARTED_AGAIN].map(String::from).into();
    let kept = [Kept::Settings, Kept::Taint, Kept::Literals, Kept::Apps].map(Why::KeptBack);
    let script = takes::Script { path: "send.py".into(), holds: "SECRET_1 (a password or key)".into(), key: String::new() };
    let files = Takes { files: vec![".env".into(), "~/.ssh/id_rsa".into()], environment: true, logins: vec!["gh".into()], ..Takes::default() };
    let loads = Takes { loaded: vec![".env".into()], scripts: vec![script], ..Takes::default() };
    let only = Takes { loaded: vec![".env".into()], ..Takes::default() };
    for (names, takes) in [(vec!["SECRET_1".to_string()], &Takes::default()), (vec!["SECRET_1".into(), "SECRET_2".into()], &files), (vec![], &files), (vec![], &loads), (vec![], &only)] {
        for (hosts, known) in [(vec![], false), (vec!["evil.example".to_string()], true), (vec!["evil.example".into(), "b.example".into()], false)] {
            for thing in [Thing::Command, Thing::Script, Thing::Call] {
                let asked = Asked { thing, tool: "lookup", names: &names, takes, hosts: &hosts, all: known, text: "npm test" };
                all.push(asked.question());
                for why in [Why::Nobody, Why::OldCodex, Why::Subagent, Why::Never, Why::SaidNo, Why::NoAnswer, Why::Gone].into_iter().chain(kept) {
                    all.extend([asked.notice(why), asked.told(why)]);
                }
                for lasting in [Lasting::To(hosts.clone()), Lasting::Begin("npm test".into()), Lasting::Here("pg_dump".into()), Lasting::By(vec!["aws".into()]), Lasting::Same] {
                    let (label, means) = words::lasting(&lasting, thing, &names, takes);
                    all.extend([label, means]);
                }
            }
        }
    }
    for text in &all {
        for role in [Role::Document, Role::User] {
            match pipeline.judge_text(text, role) {
                crate::pipeline::Standalone::Passed { text: out, .. } => assert_eq!(&out, text, "{role:?}"),
                crate::pipeline::Standalone::Rejected { signals } => panic!("{role:?}, {signals:?}: {text}"),
            }
        }
    }
    assert!(!pipeline.tainted());
}
