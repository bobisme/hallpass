//! An address that a destination lists on its own lifts the IPv4 network
//! and broadcast exclusion only for that destination's protocol and ports
//! (bn-1s36). `diff --containment` gives each newly allowed edge its own
//! counterexample, `diff --examples` tries every edge whose treatment
//! changes, and `lint` names a host listed on another network's edge.
use std::fmt::Write as _;

use hallpass::review::{Containment, decision_examples, endpoint_containment, lint};
use hallpass::{
    Decision, Destination, HostName, Pass, RefusalCode, Target,
    time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339},
};

const AT: &str = "2026-11-20T10:00:00Z";
const HEAD: &str = "format = 1\nid = \"bc-1\"\nname = \"Broadcast\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"email\"\noperator = \"Sam\"\nvalid_from = 2026-11-20T08:00:00Z\nvalid_until = 2026-11-20T17:00:00Z\nrevoked = false\n";

fn now() -> OffsetDateTime {
    OffsetDateTime::parse(AT, &Rfc3339).expect("instant")
}

/// A pass from `(label, body)` destinations.
fn pass(rules: &[(&str, &str)]) -> Pass {
    let mut text = HEAD.to_owned();
    for (label, body) in rules {
        write!(text, "\n[[destination]]\nlabel = \"{label}\"\n{body}\n").expect("write");
    }
    Pass::parse(&text).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
}

fn name(text: &str) -> HostName {
    HostName::canonical(text).expect("name")
}

fn decide(pass: &Pass, target: &str, host: Option<&str>) -> Decision {
    let target: Target = target.parse().expect("target");
    pass.permits_named(&target, host.map(name).as_ref(), now(), Duration::ZERO)
}

fn allowed_by(pass: &Pass, target: &str, host: Option<&str>) -> Option<String> {
    match decide(pass, target, host) {
        Decision::Allowed { label } => Some(label),
        Decision::Refused(_) => None,
    }
}

fn refusal(pass: &Pass, target: &str, host: Option<&str>) -> (RefusalCode, String) {
    match decide(pass, target, host) {
        Decision::Refused(r) => (r.code, r.message),
        other @ Decision::Allowed { .. } => panic!("{target}: {other:?}"),
    }
}

const SNMP: (&str, &str) = (
    "snmp-subnet",
    "network = \"198.51.100.0/28\"\nprotocol = \"udp\"\nports = 161",
);
const SSH15: (&str, &str) = (
    "ssh-on-15",
    "address = \"198.51.100.15\"\nprotocol = \"tcp\"\nports = 22",
);

fn targets(report: &Containment) -> Vec<&str> {
    report
        .counterexamples
        .iter()
        .map(|row| row.target.as_str())
        .collect()
}

#[test]
fn a_host_on_the_broadcast_address_opens_only_its_own_service() {
    let new = pass(&[SNMP, SSH15]);
    assert_eq!(
        allowed_by(&new, "198.51.100.15:22/tcp", None).as_deref(),
        Some("ssh-on-15")
    );
    let (code, message) = refusal(&new, "198.51.100.15:161/udp", None);
    assert_eq!(code, RefusalCode::NetworkOrBroadcast);
    for part in [
        "broadcast (all-ones) address",
        "198.51.100.0/28",
        "snmp-subnet",
        "only as ssh-on-15 (tcp 22), not for udp port 161",
        "do not send to it",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    // The network address and the hosts between are as before.
    assert_eq!(
        refusal(&new, "198.51.100.0:161/udp", None).0,
        RefusalCode::NetworkOrBroadcast
    );
    assert_eq!(
        allowed_by(&new, "198.51.100.14:161/udp", None).as_deref(),
        Some("snmp-subnet")
    );
    // A host listed for the network's own service is a host for it.
    let same = pass(&[
        SNMP,
        (
            "snmp-15",
            "address = \"198.51.100.15\"\nprotocol = \"udp\"\nports = 161",
        ),
    ]);
    assert_eq!(
        allowed_by(&same, "198.51.100.15:161/udp", None).as_deref(),
        Some("snmp-15")
    );
}

#[test]
fn at_an_edge_only_the_listing_destinations_decide_names_and_label() {
    let web = (
        "web",
        "network = \"198.51.100.0/28\"\nprotocol = \"tcp\"\nports = 443",
    );
    let host = (
        "app-15",
        "address = \"198.51.100.15\"\nprotocol = \"tcp\"\nports = 443\nnames = [\"app.example.com\"]",
    );
    let p = pass(&[web, host]);
    // The nameless network does not admit its broadcast address, so the
    // host's names list holds there.
    assert_eq!(
        allowed_by(&p, "198.51.100.15:443/tcp", Some("app.example.com")).as_deref(),
        Some("app-15")
    );
    assert_eq!(
        refusal(&p, "198.51.100.15:443/tcp", None).0,
        RefusalCode::NameRequired
    );
    assert_eq!(
        refusal(&p, "198.51.100.15:443/tcp", Some("other.example.com")).0,
        RefusalCode::NameNotListed
    );
    // Away from the edges a host changes nothing for other destinations.
    let inner = pass(&[
        web,
        (
            "dns-5",
            "address = \"198.51.100.5\"\nprotocol = \"udp\"\nports = 53",
        ),
    ]);
    assert_eq!(
        allowed_by(&inner, "198.51.100.5:443/tcp", None).as_deref(),
        Some("web")
    );
    // A /31 inside the /28 is not a host either.
    let p31 = pass(&[
        web,
        (
            "pair",
            "network = \"198.51.100.14/31\"\nprotocol = \"udp\"\nports = 53",
        ),
    ]);
    assert_eq!(
        refusal(&p31, "198.51.100.15:53/udp", None).0,
        RefusalCode::NetworkOrBroadcast
    );
    assert_eq!(
        allowed_by(&p31, "198.51.100.14:53/udp", None).as_deref(),
        Some("pair")
    );
}

#[test]
fn adding_a_host_on_the_edge_lists_only_what_it_opens() {
    let old = pass(&[SNMP]);
    let new = pass(&[SNMP, SSH15]);
    let report = endpoint_containment(&old, &new, now());
    assert_eq!(report.endpoint_result, "expanded", "{report:?}");
    assert_eq!(targets(&report), ["198.51.100.15:22/tcp"]);
    assert!(!report.more_counterexamples, "{report:?}");
    // Nothing else changed: the examples agree.
    let examples = decision_examples(&old, &new, now());
    let rows: Vec<_> = examples.rows.iter().map(|r| r.target.as_str()).collect();
    assert_eq!(rows, ["198.51.100.15:22/tcp"], "{examples:?}");
}

#[test]
fn an_edge_freed_by_a_removed_network_is_a_counterexample_and_an_example() {
    // .15 is the broadcast address of the /28 only. Without the /28 it is a
    // host of the /24, whose udp/161 did not change.
    let snmp24 = (
        "snmp",
        "network = \"198.51.100.0/24\"\nprotocol = \"udp\"\nports = 161",
    );
    let ssh28 = (
        "ssh",
        "network = \"198.51.100.0/28\"\nprotocol = \"tcp\"\nports = 22",
    );
    let old = pass(&[snmp24, ssh28]);
    let new = pass(&[snmp24]);
    assert!(allowed_by(&old, "198.51.100.15:161/udp", None).is_none());
    assert_eq!(
        allowed_by(&new, "198.51.100.15:161/udp", None).as_deref(),
        Some("snmp")
    );
    let report = endpoint_containment(&old, &new, now());
    assert_eq!(report.endpoint_result, "expanded", "{report:?}");
    assert_eq!(targets(&report), ["198.51.100.15:161/udp"]);
    assert!(!report.more_counterexamples, "{report:?}");
    // The removed destination is tcp/22; the examples reach udp/161 at the
    // freed edge through the unchanged /24.
    let examples = decision_examples(&old, &new, now());
    assert!(
        examples
            .rows
            .iter()
            .any(|r| r.target == "198.51.100.15:161/udp"
                && r.change == "newly-allowed"
                && r.before
                    == hallpass::review::ExampleDecision::Refused {
                        code: "network-or-broadcast"
                    }),
        "{examples:?}"
    );
}

#[test]
fn every_newly_allowed_edge_has_its_own_counterexample() {
    let snmp24 = (
        "snmp",
        "network = \"198.51.100.0/24\"\nprotocol = \"udp\"\nports = 161",
    );
    let a = (
        "a",
        "network = \"198.51.100.0/28\"\nprotocol = \"tcp\"\nports = 443",
    );
    let b = (
        "b",
        "network = \"198.51.100.16/28\"\nprotocol = \"tcp\"\nports = 443",
    );
    let old = pass(&[snmp24, a, b]);
    // Dropping both /28s frees .15, .16 and .31 for udp/161 (.0 stays the
    // /24's network address); the host on .15 opens tcp/22 there as well.
    let new = pass(&[snmp24, SSH15]);
    let report = endpoint_containment(&old, &new, now());
    assert_eq!(report.endpoint_result, "expanded", "{report:?}");
    let mut got = targets(&report);
    got.sort_unstable();
    assert_eq!(
        got,
        [
            "198.51.100.15:161/udp",
            "198.51.100.15:22/tcp",
            "198.51.100.16:161/udp",
            "198.51.100.31:161/udp",
        ],
        "{report:?}"
    );
    assert!(!report.more_counterexamples, "{report:?}");
}

#[test]
fn changing_the_listing_destination_changes_only_its_service() {
    let snmp15 = (
        "h",
        "address = \"198.51.100.15\"\nprotocol = \"udp\"\nports = 161",
    );
    let ssh15 = (
        "h",
        "address = \"198.51.100.15\"\nprotocol = \"tcp\"\nports = 22",
    );
    let old = pass(&[SNMP, snmp15]);
    let new = pass(&[SNMP, ssh15]);
    let examples = decision_examples(&old, &new, now());
    let row = |target: &str| {
        examples
            .rows
            .iter()
            .find(|r| r.target == target)
            .unwrap_or_else(|| panic!("{target}: {examples:?}"))
    };
    assert_eq!(row("198.51.100.15:161/udp").change, "changed");
    assert_eq!(row("198.51.100.15:22/tcp").change, "newly-allowed");
    let report = endpoint_containment(&old, &new, now());
    assert_eq!(targets(&report), ["198.51.100.15:22/tcp"]);
    assert!(!report.more_counterexamples, "{report:?}");
    // Removing the host narrows; keeping it is contained.
    for new in [pass(&[SNMP]), pass(&[SNMP, snmp15])] {
        let report = endpoint_containment(&old, &new, now());
        assert_eq!(report.endpoint_result, "contained", "{report:?}");
        assert_eq!(report.reason, "rules-and-ipv4-edges-covered");
    }
}

#[test]
fn a_host_on_an_edge_overlaps_no_network_but_lint_names_it() {
    let named = (
        "web",
        "network = \"198.51.100.0/28\"\nprotocol = \"tcp\"\nports = 22\nnames = [\"app.example.com\"]",
    );
    let report = lint(&pass(&[named, SSH15]), now());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.edge_findings.len(), 1, "{report:?}");
    let f = &report.edge_findings[0];
    assert_eq!(f.code, "host-on-network-edge");
    assert_eq!(f.label, "ssh-on-15");
    assert_eq!(f.network_label, "web");
    assert_eq!(f.network, "198.51.100.0/28");
    assert_eq!(f.edge, "broadcast");
    assert_eq!(f.allowed, ["tcp 22"]);
    assert!(
        f.message
            .contains("never for the services of `web`; check that the owner's written approval"),
        "{}",
        f.message
    );
    // The network address too; a host inside, a /31 or IPv6 raise nothing.
    let low = (
        "low",
        "address = \"198.51.100.0\"\nprotocol = \"udp\"\nports = 53",
    );
    let inner = (
        "inner",
        "address = \"198.51.100.3\"\nprotocol = \"udp\"\nports = 53",
    );
    let v6 = (
        "v6",
        "network = \"2001:db8::/120\"\nprotocol = \"udp\"\nports = 53",
    );
    let v6host = (
        "v6host",
        "address = \"2001:db8::\"\nprotocol = \"udp\"\nports = 53",
    );
    let report = lint(&pass(&[SNMP, low, inner, v6, v6host]), now());
    let edges: Vec<_> = report
        .edge_findings
        .iter()
        .map(|f| (f.label.as_str(), f.edge))
        .collect();
    assert_eq!(edges, [("low", "network")]);
}

/// A small deterministic generator (xorshift64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A destination inside 198.51.100.0/28: a /28, /29, /30, /31 or host,
/// on ports within 1-3, sometimes with names.
fn random_body(rng: &mut Rng) -> String {
    let prefix = 28 + rng.below(5);
    let size = 1u64 << (32 - prefix);
    let start = rng.below(16 / size) * size;
    let scope = if prefix == 32 {
        format!("address = \"198.51.100.{start}\"")
    } else {
        format!("network = \"198.51.100.{start}/{prefix}\"")
    };
    let protocol = if rng.below(2) == 0 { "tcp" } else { "udp" };
    let lo = 1 + rng.below(3);
    let hi = lo + rng.below(4 - lo);
    let ports = if lo == hi {
        lo.to_string()
    } else {
        format!("\"{lo}-{hi}\"")
    };
    let names = match rng.below(4) {
        0 => "\nnames = [\"a.example.com\"]",
        1 => "\nnames = [\"a.example.com\", \"b.example.com\"]",
        _ => "",
    };
    format!("{scope}\nprotocol = \"{protocol}\"\nports = {ports}{names}")
}

/// Whether `d` admits the request as the decision applies it: at an IPv4
/// network or broadcast address of a listed network, only a destination
/// that lists the address on its own admits.
fn admits(pass: &Pass, d: &Destination, t: &Target, host: Option<&HostName>) -> bool {
    let edge = pass
        .destinations
        .iter()
        .any(|e| e.network.is_network_or_broadcast(t.ip()));
    d.network.contains(t.ip())
        && d.protocol == t.protocol()
        && d.ports.contains(t.port())
        && (d.names.is_empty() || host.is_some_and(|n| d.names.contains(n)))
        && (!edge || d.network.is_host())
}

fn range_of(d: &Destination, port: u16) -> Option<(u16, u16)> {
    d.ports
        .normalized_ranges()
        .into_iter()
        .find(|&(lo, hi)| (lo..=hi).contains(&port))
}

/// A random OLD and a NEW that keeps, changes, drops or adds its
/// destinations under the same labels.
fn random_pair(rng: &mut Rng) -> (Pass, Pass) {
    let old: Vec<String> = (0..=rng.below(4)).map(|_| random_body(rng)).collect();
    let mut new: Vec<String> = (0..=rng.below(4))
        .filter_map(|i| {
            let i = usize::try_from(i).expect("index");
            match (old.get(i), rng.below(4)) {
                (Some(_), 0) => None,
                (Some(body), 1) => Some(body.clone()),
                _ => Some(random_body(rng)),
            }
        })
        .collect();
    if new.is_empty() {
        new.push(random_body(rng));
    }
    let labelled = |bodies: &[String]| -> Pass {
        let labels: Vec<String> = (0..bodies.len()).map(|i| format!("d{i}")).collect();
        let rules: Vec<(&str, &str)> = labels
            .iter()
            .map(String::as_str)
            .zip(bodies.iter().map(String::as_str))
            .collect();
        pass(&rules)
    };
    (labelled(&old), labelled(&new))
}

type Request = (Target, Option<HostName>);

fn allows(p: &Pass, (target, host): &Request) -> bool {
    p.destinations
        .iter()
        .any(|d| admits(p, d, target, host.as_ref()))
}

/// Every request NEW allows and OLD refuses, after checking that both
/// decide as the documented rule says.
fn new_allowances(old: &Pass, new: &Pass, requests: &[Request]) -> Vec<Request> {
    for request in requests {
        for p in [old, new] {
            let got = matches!(
                p.permits_named(&request.0, request.1.as_ref(), now(), Duration::ZERO),
                Decision::Allowed { .. }
            );
            assert_eq!(allows(p, request), got, "{request:?}\n{p:?}");
        }
    }
    requests
        .iter()
        .filter(|r| allows(new, r) && !allows(old, r))
        .cloned()
        .collect()
}

/// With `more_counterexamples` false, each class holds a counterexample.
/// At an edge of OLD the class is the edge, the NEW destination and its
/// port range; elsewhere the destination and its port range.
fn assert_every_class_shown(old: &Pass, new: &Pass, report: &Containment, fresh: &[Request]) {
    let rows: Vec<Request> = report
        .counterexamples
        .iter()
        .map(|r| {
            (
                r.target.parse().expect("target"),
                r.name.as_deref().map(name),
            )
        })
        .collect();
    let old_edge = |t: &Target| {
        old.destinations
            .iter()
            .any(|e| e.network.is_network_or_broadcast(t.ip()))
    };
    for (target, host) in fresh {
        for d in new
            .destinations
            .iter()
            .filter(|d| admits(new, d, target, host.as_ref()))
        {
            let range = range_of(d, target.port());
            let shown = rows.iter().any(|(t, h)| {
                admits(new, d, t, h.as_ref())
                    && range_of(d, t.port()) == range
                    && old_edge(t) == old_edge(target)
                    && (!old_edge(target) || t.ip() == target.ip())
            });
            assert!(
                shown,
                "{target} {host:?} through {}: no counterexample\n{old:?}\n{new:?}\n{report:?}",
                d.label
            );
        }
    }
}

#[test]
fn edge_classes_agree_with_brute_force_enumeration() {
    let names: Vec<Option<HostName>> = [
        None,
        Some("a.example.com"),
        Some("b.example.com"),
        Some("c.example.com"),
    ]
    .into_iter()
    .map(|n| n.map(name))
    .collect();
    let requests: Vec<Request> = (0..16)
        .flat_map(|host| {
            (1..=4).flat_map(move |port| {
                ["tcp", "udp"].into_iter().map(move |proto| {
                    format!("198.51.100.{host}:{port}/{proto}")
                        .parse::<Target>()
                        .expect("target")
                })
            })
        })
        .flat_map(|t| names.iter().map(move |n| (t, n.clone())))
        .collect();
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let (mut proved, mut refuted, mut complete) = (0, 0, 0);
    for _ in 0..2500 {
        let (old, new) = random_pair(&mut rng);
        let fresh = new_allowances(&old, &new, &requests);
        let report = endpoint_containment(&old, &new, now());
        if fresh.is_empty() {
            proved += 1;
            assert_eq!(report.endpoint_result, "contained", "{old:?}\n{new:?}");
            continue;
        }
        refuted += 1;
        assert_eq!(
            report.endpoint_result, "expanded",
            "{old:?}\n{new:?}\n{report:?}"
        );
        for row in &report.counterexamples {
            let request = (
                row.target.parse().expect("target"),
                row.name.as_deref().map(name),
            );
            assert!(allows(&new, &request) && !allows(&old, &request), "{row:?}");
        }
        if !report.more_counterexamples {
            complete += 1;
            assert_every_class_shown(&old, &new, &report, &fresh);
        }
    }
    assert!(
        proved > 300 && refuted > 300 && complete > 200,
        "{proved} {refuted} {complete}"
    );
}
