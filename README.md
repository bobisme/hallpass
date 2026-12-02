# hallpass

![HALLPASS — Permission slips for authorized tests. Two cloaked figures exchange a paper pass beside a misty stone bridge.](docs/hallpass.webp)

**hallpass** keeps authorized network tests inside what the owner approved.

Before a test tool touches a system that isn't yours, such as a
penetration test, a SIP or HTTP load test, a chaos or canary run, or an AI
agent sending probes, it asks hallpass: "may I send this to
192.0.2.10:5060/udp right now?" hallpass checks the owner's written
approval (the _pass_: who approved, which exact addresses and ports, from
when until when, and how many calls, requests or bytes) and answers yes or
no. On yes, it records the spend, so every process in the run draws on the
same budget and none can overshoot it.

Use it when a mistake would be yours to explain: one wrong address, a
window that has closed, a test that ran ten times longer than agreed.
Compared with an allowlist in a config file, hallpass also:

- refuses on the exact boundary: the network and broadcast addresses of a
  range, IPv4 hidden inside IPv6, link-local cloud metadata;
- keeps counting across crashes, and notices a deleted, rolled-back or
  copied ledger instead of starting from zero;
- keeps a revoked approval revoked, even if an old copy of the pass is put
  back;
- leaves evidence afterwards: what was spent, against which destination,
  under which approval, checked against the signed pass when there is one.

It is advisory: it answers tools that ask, and they must obey. It does not
filter traffic (pair it with an egress filter for enforcement), share a
budget between machines, or rate-limit individual packets. It is a Rust
library and a command line tool; other tools run the command with `--json`.

## Install

```shell
cargo install --locked --git https://github.com/bobisme/hallpass.git
```

Linux and other Unix systems only (it relies on Unix file modes and
`flock`).

## Two-minute example

```shell
hallpass init                   # writes engagement.pass.toml: commented template, mode 0600, approves nothing
$EDITOR engagement.pass.toml    # copy in the owner's written approval
hallpass check                  # lists every problem, with what to do
```

Run commands in the directory that holds the pass. With no `--pass`, hallpass
uses the one `*.pass.toml` there and says so on standard error. With none, or
several, give `--pass FILE`.

A historical example using a documentation address. For a live engagement,
enter the window from the owner's written approval.

```toml
format = 1
id = "example-2026-11"
name = "Example voice edge"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "sip-edge"
address = "192.0.2.10"
protocol = "udp"
ports = [5060, "10000-10100"]

[ceilings]
calls = 6
```

At 09:00 UTC on November 20, 2026, this pass gave these results (`…`
marks text left out; a test runs them):

```console
$ hallpass status
hallpass: using engagement.pass.toml (found in this directory)
Pass example-2026-11 "Example voice edge" (engagement.pass.toml)
Approved by: Pat Owner, Example Corp (reference: email of 2026-11-18)
Operator: Sam Tester
Window: VALID, 8 h 0 min left (2026-11-20T08:00:00Z to 2026-11-20T17:00:00Z)
Destinations:
  sip-edge         192.0.2.10               udp 5060, 10000-10100
Ceilings:
  calls            6 total, 0 spent, 6 left
Digest: sha256:b28f258fae01359f444e7c4922e65cffffc727189a53e0dfdb42f1f71afb4905
Declared breadth: IPv4 1, IPv6 0.
Ledger: none yet (nothing spent)

$ hallpass permits --to 192.0.2.10:5060/udp
hallpass: using engagement.pass.toml (found in this directory)
ALLOWED: 192.0.2.10:5060/udp by destination sip-edge of pass example-2026-11 (window: …)

$ hallpass permits --to 192.0.2.11:5060/udp; echo $?
hallpass: using engagement.pass.toml (found in this directory)
REFUSED: 192.0.2.11:5060/udp: 192.0.2.11 is not in any destination of this pass; do not touch it.
  - If the owner approved it, they must add it to the pass in writing.
More: `hallpass help targets`.
2

$ hallpass spend calls --to 192.0.2.10:5060/udp --note "first call"
hallpass: using engagement.pass.toml (found in this directory)
RECORDED: 1 calls for 192.0.2.10:5060/udp by destination sip-edge (1 of 6 spent, 5 left; ledger entry 1)

$ hallpass ledger show
hallpass: using engagement.pass.toml (found in this directory)
Ledger of pass example-2026-11 (engagement.pass.toml.ledger)
    seq  time                  counter                 n  digest               details
      1  2026-11-20T09:00:00Z  calls                   1  sha256:b28f258fae01  DEBIT of 1 counter(s) receipt: targets "192.0.2.10:5060/udp" label "sip-edge"  note: first call
Totals:
  calls            1 spent of 6
Ledger: logical entries after the header: 1; chain verified, the witness matches
Current pass digest: sha256:b28f258fae01359f444e7c4922e65cffffc727189a53e0dfdb42f1f71afb4905
```

If anything goes wrong, run `hallpass doctor`.
It changes nothing in the pass, the ledger or the witness, and names the
one command to run next with the real paths, or says what only you can
decide.

hallpass keeps a small state file per pass in `~/.local/state/hallpass`
(or `$XDG_STATE_HOME/hallpass`). It is how hallpass notices a ledger that
was deleted, rolled back or copied, so keep `HOME` and `XDG_STATE_HOME`
stable for the length of an engagement.

## From a script or another tool

Add `--json` and follow one rule: send only after `spend` exits 0 with
`"command": "spend"`, `"result": "allowed"`, `"test_clock": false`, a `seq`
(for `--batch`, on each unit), and the targets and charges you asked for.
Exit 2 is a refusal and records nothing; exit 1 is an error, described on
standard output.

```shell
hallpass --json spend calls --to 192.0.2.10:5060/udp --caller-ref run-1/unit-1 --require-new-ref
hallpass --json ledger receipt --caller-ref run-1/unit-1   # lost the reply? look it up before retrying
hallpass --json spend --batch units.jsonl                  # many units, one JSON object per line, all or none
```

Rust tools use the library instead: `Hallpass::open(path)`, then
`.permits()`, `.spend()`, `.spend_batch()` and `.receipt()`. Run
`cargo doc --open` for the API and a worked example.

## Everything else: `hallpass help`

```shell
hallpass tldr                   # one screen: the commands to copy and the caller rule
hallpass --help                 # the commands, then the same quick reference
hallpass help spend             # one command: an example, the steps, the next step
hallpass help topics            # the concepts, such as targets, counters or witness
hallpass help witness           # one topic
hallpass --verbose help spend   # every option and detail
hallpass --json help spend      # the same, for a program
```

The files under `docs/` are reference for people who work on hallpass
itself; you do not need them to use it.
