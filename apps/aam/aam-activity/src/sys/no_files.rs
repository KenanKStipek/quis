//! Writing on a system where the rights of a folder can't be checked yet: nothing is written.

use std::path::Path;

use crate::book::Line;

#[derive(Debug, Clone)]
pub struct Files;

impl Files {
    pub fn new(_dir: &Path) -> Files {
        Files
    }

    pub fn append(&self, _stem: &str, _lines: &[Line]) -> Option<bool> {
        None
    }

    pub fn show(&self, _stem: &str, _content: &str) -> Option<()> {
        None
    }

    pub fn hide(&self, _stem: &str) {}

    pub fn sweep(&self, _now: i64) {}

    pub fn forget(&self) {}

    pub fn clear(&self) -> (usize, bool) {
        (0, true)
    }
}
