# Security

`quis` handles what people most need to keep private, so a report is welcome, also one you aren't sure about.

## How to report

Please report privately, not in an issue or a pull request:

- on GitHub, the surest way: the **Security** tab of this repository,
  [**Report a vulnerability**](https://github.com/KenanKStipek/quis/security/advisories/new); or
- by email: <hello@archangelmichael.app>.

It helps to know the version (`quis --version`), the system, how to see it happen, and what it could be used for. Use
made-up values, `sk-test-CANARY-0000` or `jane@example.com`, never a real secret.

We aim to answer within a week, and tell you how it goes until a fix is out. Whoever reports is named in the
release notes, if they want to be.

## What belongs here

The engine, the `quis` program, its plugin and extensions, the packages, and the files of a release. Above all:

- a way for a real value, or the list that turns placeholders back into values, to reach a disk, a log or the network;
- a way for a web page, a file or a model's answer to have `quis` put a real value where it doesn't belong;
- a way to use the local proxy from another program or a web page;
- a text that takes the engine very long, or makes it fail so that something is sent unchecked.

Before a command sends a password or key to another computer, `quis` asks the person (README, "What it doesn't find"). A
command that sends one without that question belongs here, unless the README names the way it took: those are known, and
you needn't report them.

A key, a personal number or an attack that `quis` simply doesn't know isn't a secret: open an issue. No filter finds
everything, and <https://archangelmichael.app/docs/#found> says what it doesn't look for.

The newest release gets the fixes.
