#!/usr/bin/env python3
"""Generate tests/fixtures/names_code.jsonl: synthetic developer text for name detection
(design §7.2) — name-like identifiers (get_will(), class Grace, MarkDown, JaneDoe), CI YAML
(name: Setup Node), package.json, licence headers, docstrings and git logs whose authors are
labelled person mentions. Every name is made up for this file; addresses are example.com.

Each line: {"id", "kind", "text", "gold": [[start, end], ...]} with UTF-8 byte offsets of the
person mentions a reader would call names (lowercase handles included: honest misses).

    python3 tests/fixtures/gen_names_code.py
"""

import json
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "names_code.jsonl")

# (kind, text with ⟦name⟧ marks)
ITEMS = [
    ("identifier", "def get_will(self):\n    return self.will"),
    ("identifier", "class Grace(BaseModel):\n    period_days: int = 10"),
    ("identifier", "html = MarkDown.render(source)"),
    ("identifier", 'const JaneDoe = require("./fixtures/jane-doe");'),
    ("identifier", "fn frank_report(input: &str) -> Report { todo!() }"),
    ("identifier", "let rose = Rose::new(Color::Red);"),
    ("identifier", "enum Season { Spring, Summer, Autumn, Winter }"),
    ("identifier", 'import Hope from "hope-ui";\nexport default Hope;'),
    ("identifier", "user.firstName = form.firstName.value;"),
    ("identifier", "SELECT first_name, last_name FROM users WHERE id = 7;"),
    ("identifier", "public class MarkSweepCollector extends Collector {}"),
    ("identifier", "if (will_retry && !grace_expired) { schedule(); }"),
    ("identifier", "from django.contrib.auth.models import User\nUser.objects.filter(is_staff=True)"),
    ("identifier", "kafka-console-consumer --topic orders --from-beginning"),
    ("identifier", "julia> using DataFrames, CSV"),
    ("identifier", "pipeline { agent any; stages { stage('Build') { steps { sh 'make' } } } }"),
    ("ci_yaml", "- name: Setup Node\n  uses: actions/setup-node@v4\n  with:\n    node-version: 20"),
    ("ci_yaml", "jobs:\n  build:\n    name: Build and Test\n    runs-on: ubuntu-latest"),
    ("ci_yaml", "- name: Upload Coverage\n  run: codecov --flags unit"),
    ("ci_yaml", "services:\n  postgres:\n    image: postgres:16\n    env:\n      POSTGRES_USER: app"),
    ("package_json", '{\n  "name": "grace-ui",\n  "version": "1.4.2",\n  "author": "⟦Jennifer Okonkwo⟧ <jennifer@example.com>",\n  "license": "MIT"\n}'),
    ("package_json", '{\n  "name": "@acme/will-o-wisp",\n  "contributors": ["⟦Lukas Becker⟧ <lukas@example.com>", "⟦Ana García⟧ <ana@example.com>"]\n}'),
    ("package_json", '{\n  "name": "markdown-tools",\n  "author": {"name": "⟦Thomas Brandt⟧", "email": "thomas@example.com"}\n}'),
    ("package_json", '[package]\nname = "rose-tree"\nversion = "0.3.1"\nauthors = ["⟦Sophie Lambert⟧ <sophie@example.com>"]'),
    ("package_json", 'setup(\n    name="hope-cli",\n    author="⟦Daniel Weber⟧",\n    author_email="daniel@example.com",\n)'),
    ("licence", "// Copyright (c) 2024 ⟦Thomas Brandt⟧\n// SPDX-License-Identifier: MIT"),
    ("licence", "# Copyright 2021-2025 ⟦María López⟧ and contributors\n# Licensed under the Apache License, Version 2.0"),
    ("licence", "/*\n * Copyright (C) 2019 The Grace Project Authors\n * SPDX-License-Identifier: BSD-3-Clause\n */"),
    ("licence", "Copyright © 2023 ⟦Pierre Moreau⟧. All rights reserved."),
    ("licence", "MIT License\n\nCopyright (c) 2022 Summer Labs"),
    ("git_log", "commit 9fceb02d0ae598e95dc970b74767f19372d61af8\nAuthor: ⟦Maria Fernández⟧ <maria@example.com>\nDate:   Tue Mar 3 09:12:44 2026 +0100\n\n    Fix the parser for nested lists"),
    ("git_log", "commit 1b2c3d4e5f60718293a4b5c6d7e8f90112233445\nAuthor: ⟦Jürgen Hartmann⟧ <jh@example.com>\nDate:   Wed Mar 4 17:02:10 2026 +0100\n\n    Behebe Absturz beim Start"),
    ("git_log", "Fix flaky test in the cache layer\n\nSigned-off-by: ⟦Chloé Girard⟧ <chloe@example.com>\nReviewed-by: ⟦Kevin Walker⟧ <kevin@example.com>"),
    ("git_log", "Co-authored-by: ⟦Priyanka Iyer⟧ <priyanka@example.com>\nCo-authored-by: ⟦Obinna Eze⟧ <obinna@example.com>"),
    ("git_log", "a1b2c3d (HEAD -> main) Merge pull request #412 from ⟦jdoe⟧/fix-grace-period"),
    ("git_log", "* 3e4f5a6 - Bump will-retry to 2.0 (2 days ago) <⟦Mark Allen⟧>"),
    ("git_log", "Merge branch 'release/summer-2026' into main"),
    ("docstring", '"""Utilities for parsing dates.\n\nAuthor: ⟦Lukas Becker⟧\n"""'),
    ("docstring", "/**\n * Renders the invoice.\n * @author ⟦Isabelle Fournier⟧\n */"),
    ("docstring", "/// Retries with backoff. See the design note by ⟦Sarah Thompson⟧."),
    ("docstring", "# Maintainer: ⟦Raphaël Dubois⟧ <raphael@example.com>"),
    ("comment", "# TODO(⟦sarah⟧): handle timeouts in the retry loop"),
    ("comment", "// FIXME(⟦Jennifer⟧): the grace period is off by one"),
    ("comment", "# Ask ⟦Thomas⟧ before changing the schema."),
    ("comment", "// Hope this works on Windows too"),
    ("comment", "/* Will be removed in v3. */"),
    ("comment", "-- Mark rows as archived instead of deleting them"),
    ("comment", "# Uses Dijkstra's algorithm on the dependency graph"),
    ("comment", "// Kalman filter tuned by hand; see notes"),
    ("codeowners", "# CODEOWNERS\n/docs/ @⟦jdoe⟧ @⟦msmith⟧\n/src/ @acme/core"),
    ("markdown", "## Contributors\n\n- ⟦Ana García⟧ (@agarcia)\n- ⟦Lukas Becker⟧ (@lbecker)\n- ⟦Chloé Girard⟧ (@cgirard)"),
    ("markdown", "Thanks to ⟦Emily Clark⟧ for the review and to the Rust team for the compiler."),
    ("markdown", "Built with React, Vue and Svelte examples; see the Jest and Mocha configs."),
    ("issue", "Reported by ⟦Daniel Weber⟧ on Slack: the export fails for files over 2 GB."),
    ("issue", "@⟦mhernandez⟧ can you take a look? cc @⟦kwalker⟧"),
    ("issue", "Steps to reproduce:\n1. Open Settings\n2. Click Grace Period\n3. Save"),
    ("csv", "first_name,last_name,email\n⟦Jennifer⟧,⟦Okonkwo⟧,jennifer@example.com\n⟦Thomas⟧,⟦Brandt⟧,thomas@example.com"),
    ("json", '{"user": {"firstName": "⟦Sophie⟧", "lastName": "⟦Lambert⟧", "role": "editor"}}'),
    ("json", '{"name": "summer-sale", "discount": 0.2, "active": true}'),
    ("log", "2026-03-03T09:12:44Z INFO user=⟦jdoe⟧ action=login ip=192.0.2.10"),
    ("log", "[warn] Will retry in 30s (attempt 2 of 5)"),
]


def main() -> None:
    rows = []
    for n, (kind, marked) in enumerate(ITEMS, 1):
        text, gold, at = "", [], 0
        parts = marked.split("⟦")
        text = parts[0]
        for part in parts[1:]:
            name, rest = part.split("⟧", 1)
            start = len(text.encode())
            text += name
            gold.append([start, len(text.encode())])
            text += rest
        rows.append({"id": f"code-{n:03d}", "kind": kind, "text": text, "gold": gold})
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(rows)} items, {sum(len(r['gold']) for r in rows)} person mentions")


if __name__ == "__main__":
    main()
