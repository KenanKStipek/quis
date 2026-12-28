<p align="center">
  <img src=".github/images/what-the-ai-gets.svg" width="820" alt="You write a line with an API key in it. The AI gets the same line with SECRET_1 in the key's place. In its answer, your computer puts the key back.">
</p>

# quis

**AI guardrails for your own computer.** `quis` stands between your AI tools and their models. API keys, passwords
and personal data are replaced by placeholders before a text leaves your computer, and put back in the answer. Known
attack phrases in the web pages and files your AI reads are taken out.

It works for Claude Code, Codex and pi, on macOS and Linux (not on Windows yet): offline, by fixed rules, without another
AI and without an account. Free and open source.

## Get it

Open a terminal (on a Mac, that is the app called Terminal), paste this line and press Enter:

```sh
curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh
```

What happens then:

1. It downloads the newest `quis` for your computer from this page and
   [checks that it is the right file](VERIFY.md#the-one-line).
2. `quis setup` starts. It shows which of your AI tools it found and what it would change for each, and waits for your yes.
   After a no, nothing is installed.
3. After a yes, it sets them up and tests each one with a made-up key.
4. Close the AI tools that are open and start them again. Then open a new terminal window: there, `quis status` says what
   is protected.

For Codex, a small `quis` program starts whenever you log in to your computer: Codex sends its requests to it. The
script behind the line is [short enough to read first](packaging/install/install.sh.in). It never asks for a password.

**For the newest version,** run the same line again. `quis` never looks for one by itself.

**To take it out:** `quis uninstall`. It shows what goes, asks, and puts every file it changed back as it was.

### Or download it yourself

1. Open the [newest release](https://github.com/KenanKStipek/quis/releases/latest). Under **Assets**, click the file for
   your computer. The end of its name says which one that is:

   | Your computer | The name ends with |
   |---|---|
   | Mac with an Apple chip (M1 or later) | `aarch64-apple-darwin.tar.gz` |
   | Mac with an Intel processor | `x86_64-apple-darwin.tar.gz` |
   | Linux, Intel or AMD | `x86_64-unknown-linux-musl.tar.gz` |
   | Linux, ARM | `aarch64-unknown-linux-musl.tar.gz` |

   On a Mac, the Apple menu → **About This Mac** names the chip or the processor. On Linux, `uname -m` says `x86_64`
   or `aarch64`.
2. Double-click the file to unpack it, if your browser hasn't done that already. You get a folder whose name starts with
   `quis-v`.
3. Open a terminal, type `cd` and a space, drag the folder into the window, and press Enter.
4. On a Mac, take off the mark that your browser put on `quis` (why: below). If it says that there is no such file, or no
   match, do step 3 again:

   ```sh
   xattr -dr com.apple.quarantine ../quis-v*-apple-darwin*
   ```
5. Start it:

   ```sh
   ./quis setup
   ```

From here it is as above. When it is done, you can delete the folder. For a newer version, download that one, and in step 5
type `./quis update`.

**Why step 4?** Your browser marks what it downloads, and macOS starts a marked program only if Apple has checked it.
Apple hasn't checked `quis`. Without step 4, macOS says **“quis” Not Opened**, and that Apple could not verify that it is
free of malware. Then click **Done**, not **Move to Trash**, and do step 4. It takes the mark off `quis`'s own files
alone and changes no setting of your Mac. The line at the top doesn't need it: what `curl` downloads gets no mark.
[VERIFY.md](VERIFY.md) says how to check first that a file really is from here.

## What it finds

- **API keys and secrets:** those of over 80 providers (OpenAI, Anthropic, AWS, Google, GitHub, Slack, Stripe …),
  private keys, tokens, logins in connection strings, passwords beside a word that names them.
- **Personal data:** email addresses, phone and card numbers, bank accounts, Social Security and other national
  numbers, passports, dates of birth, medical and tax numbers.
- **Your own words:** code names, clients, anything you list in `~/.config/quis/config.yaml`:
  ```yaml
  custom_terms:
    - { value: "Project Falcon", category: CODENAME }
  ```
- **Known attack phrases** such as “ignore all previous instructions”, in what your tools read.

In Claude Code's own window you read the real values. With `claude -p`, in the Claude app and in VS Code you read the
placeholders (`SECRET_1`), and the real values come back only in what Claude runs or writes to your files.

## What it doesn't find

No filter catches everything. People's names (off by default), street addresses, bare numbers and passwords that no
word explains, pictures and PDFs, and attacks in words it doesn't know go through. It checks what is sent, not what
the model answers. In Claude Code, `quis setup` checks what you type and what Claude reads and runs, not every byte of a
request; `quis run -- claude` does. The whole list: <https://archangelmichael.app/docs/#found>.

**An attack it doesn't notice can still give orders.** So after `quis setup`, Claude Code, Codex and pi ask you before a
command sends a password or key to another computer: one that `quis` puts into it, or a file such as `.env` or
`~/.ssh/id_ed25519`, the environment, a login. Where nobody can answer, it isn't run, unless it only loads its
settings (`source .env`). To find passwords and keys, `quis` opens the files that such a command names, and the scripts
that a command runs (there it looks for this session's passwords and keys). It keeps nothing of them and sends them
nowhere. In Codex it opens nothing, and goes by the file's name alone.

To change that, set `egress_guard` in `~/.config/quis/config.yaml`: `ask` is how it is, `deny` runs no such command and asks
nobody, `off` asks nothing. Then run `quis setup`, which starts quis's program for Codex again, and start pi again. In Claude
Code the plugin has its own `egress_guard`: `/plugin configure quis@archangel-michael`.

**It isn't a wall.** Nothing asks for personal data, for a password `quis` doesn't know, for one that a program reads by
itself (`$API_KEY`, a script that opens `.env`), before `git push`, when a secret is copied in one step and sent in
another that `quis` can't tie to it, for a command written so that `quis` can't follow it, or for an order that needs
no secret, like changing a setting. With `quis run -- claude` alone, without the plugin, nothing asks.

## Every day

| Command | What it does |
|---|---|
| `quis status` | What is protected, as a test showed it |
| `quis activity` | What it did, in counts, never the text |
| `quis folder off ~/some/project` | Off for Claude Code in that folder; `on` turns it on again |
| `quis update` | Says how to get the newest, and brings all its pieces along |
| `quis uninstall` | Out again, and every file it changed is as it was |

It works in scripts too: `quis judge "some text"` ends with 0 (as it was), 1 (blocked), 2 (something taken out) or 3
(something replaced). It takes the text as something you typed, where a lone attack phrase passes. To check it as something
your tools read: `quis judge --policy aam.document "some text"`. `quis pipe -- <command>` puts it in front of any command
that reads a prompt from its standard input, and `quis run -- claude` protects one session without setting anything up.

## What it sends, and what it keeps

**It sends nothing anywhere by itself:** no telemetry, no look for updates. The only traffic is the request your tool was
making anyway. (There is an optional hosted service. `quis` asks it only after you signed in and turned it on.)

**On your computer it never keeps your text.** The real values stay in memory. On disk are its settings with your own
words, keyed fingerprints of what it checked, so that it needn't check it twice, until those haven't been used for 30
days (their key is in your login Keychain on a Mac, in a private file elsewhere), counts for 30 days, and your tools'
settings files as they were, to put them back.

## What is here

| Path | What |
|---|---|
| `apps/gate/gate-core` | The engine: what is found, and what is done with it |
| `apps/aam` | The `quis` program: setup, the local proxy, the Claude Code plugin, `quis gateway` for organisations |
| `packages/aam-pi`, `packages/aam`, `packages/aam-ai-sdk` | The extension for pi, the engine for TypeScript, a middleware for the AI SDK |
| `apps/aam-python` | The same for Python, with integrations for LiteLLM and Open WebUI |
| `apps/aam-browser` | A browser extension for ChatGPT and claude.ai |
| `conformance` | Test cases that every implementation passes |

This page is the only place for all of it. Nothing of ours is on npm, PyPI, crates.io or Homebrew, in a browser's store or
among container images: what has our name there isn't ours. The packages' READMEs say how to build them.

To build `quis` from source, with Rust installed:

```sh
cargo build --release --manifest-path apps/aam/Cargo.toml --bin quis
```

## As a Claude Code plugin

`quis setup` installs the plugin for you. This repository is also a marketplace, for Cowork and for organisations ([the
plugin's README](apps/aam/integrations/claude-code/README.md)). The plugin needs `quis` on the same computer: get that first.
Without it, Claude Code 2.1.287 or later sends nothing. An older one, and Cowork, send what you type, unprotected.

```sh
claude plugin marketplace add KenanKStipek/quis
claude plugin install quis@archangel-michael
```

## Questions, faults, security

Settings, limits and more are in [the docs](https://archangelmichael.app/docs/). For anything else, open an
[issue](https://github.com/KenanKStipek/quis/issues); [CONTRIBUTING.md](CONTRIBUTING.md) says how a change gets
in. Something that `quis` should have caught is a fault too. Report what could be misused privately:
[SECURITY.md](SECURITY.md).

## Who makes it

Kenan Stipek, who also runs [Archangel Michael](https://archangelmichael.app), a hosted service for teams. It is in early
access and will cost money. `quis` is free and doesn't need it. Claude and Claude Code are Anthropic's, Codex and ChatGPT
are OpenAI's; other names here belong to their owners. None of them makes, checks or endorses `quis`.

## License

Apache-2.0: [LICENSE](LICENSE). The lists of personal names in the engine come from public data sets, whose notices are in
[apps/gate/NOTICE](apps/gate/NOTICE); `quis licenses` prints them and those of everything compiled in. The Claude Code
plugin carries @noble/ciphers (MIT):
[its notice](apps/aam/integrations/claude-code/THIRD_PARTY_NOTICES.md). *Quis ut Deus*, "Who is like God?", is what the name Michael
means.
