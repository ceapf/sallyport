//! The recap line a launch shows last, just above its question (RT-MAN-05): how many lines are
//! above it and what the manifest grants, in numbers; all that varies is its digits, the fixed
//! words for hosts that are wide open and the fixed ending for the graphics card. Each count has a
//! counted and a not-counted case for every rule it follows.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::Fixture;
use sally_core::manifest::recap;

/// The recap of `body` with `above` lines above it.
#[track_caller]
fn recap_of(f: &Fixture, body: &str, above: usize) -> String {
    let v = f
        .load(body)
        .unwrap_or_else(|e| panic!("{e:#?}\n{body}"))
        .manifest;
    recap(&v, above)
}

/// Every number of `body`'s recap after the lines above it, in order: writable mounts, mounts,
/// allowed host rules, credential grants, MCP servers started at launch, tools that run unasked.
#[track_caller]
fn numbers(f: &Fixture, body: &str) -> [usize; 6] {
    let line = recap_of(f, body, 0);
    let rest = line
        .strip_prefix("Recap: 0 lines above; writable mounts ")
        .unwrap_or_else(|| panic!("{line}"));
    let found: Vec<usize> = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty())
        .map(|n| n.parse().unwrap())
        .collect();
    found.try_into().unwrap_or_else(|_| panic!("{line}"))
}

/// Four of them: writable mounts, allowed host rules, credential grants, tools that run unasked.
#[track_caller]
fn counts(f: &Fixture, body: &str) -> [usize; 4] {
    let [writable, _, hosts, grants, _, unasked] = numbers(f, body);
    [writable, hosts, grants, unasked]
}

fn mount(host: &str, guest: &str, mode: &str) -> String {
    format!("    - host: \"{host}\"\n      guest: {guest}\n      mode: {mode}\n")
}

fn mounts(entries: &[String]) -> String {
    format!("filesystem:\n  mounts:\n{}", entries.concat())
}

/// A brokered mount of `~/code/myproject` with `approve` lists written as given (YAML flow
/// lists, or `None` for no `approve`).
fn brokered(writes: Option<&str>, deletes: Option<&str>) -> String {
    let mut m = mount("~/code/myproject", "/workspace/p", "brokered");
    if writes.is_some() || deletes.is_some() {
        m.push_str("      approve:\n");
    }
    if let Some(w) = writes {
        m.push_str(&format!("        writes: {w}\n"));
    }
    if let Some(d) = deletes {
        m.push_str(&format!("        deletes: {d}\n"));
    }
    mounts(&[m])
}

fn tools(builtin: &str) -> String {
    format!("tools:\n  builtin: [{builtin}]\n")
}

#[test]
fn the_recap_has_one_fixed_form() {
    let f = Fixture::new();
    assert_eq!(
        recap_of(&f, "", 17),
        "Recap: 17 lines above; writable mounts 0 of 0, allowed host rules 0, credential grants 0, \
         MCP servers started at launch 0, tools that run unasked 0."
    );
}

/// The graphics card is named by a fixed ending, for `all` alone: `auto` and 0 are the processor,
/// and a number above 0 is refused at the start.
#[test]
fn the_recap_names_the_graphics_card_when_it_is_asked_for() {
    let f = Fixture::new();
    let plain = recap_of(&f, "", 17);
    for layers in ["auto", "0", "5"] {
        let said = recap_of(&f, &format!("  gpu_layers: {layers}\n"), 17);
        assert_eq!(said, plain, "{layers}");
    }
    assert_eq!(
        recap_of(&f, "  gpu_layers: all\n", 17),
        "Recap: 17 lines above; writable mounts 0 of 0, allowed host rules 0, credential grants 0, \
         MCP servers started at launch 0, tools that run unasked 0; the model runs on the graphics \
         card."
    );
}

#[test]
fn writable_mounts_count_rw_staged_and_brokered_with_a_write_tool() {
    let f = Fixture::new();
    let one = |mode: &str, builtin: &str| {
        let body = format!(
            "{}{}",
            mounts(&[mount("~/code/myproject", "/workspace/p", mode)]),
            tools(builtin)
        );
        counts(&f, &body)[0]
    };
    assert_eq!(one("ro", "fs_read, fs_write, fs_delete"), 0);
    assert_eq!(one("rw", "fs_read"), 1);
    assert_eq!(one("staged", "fs_read"), 1);
    assert_eq!(one("brokered", "fs_read"), 0);
    assert_eq!(one("brokered", "fs_write"), 1);
    assert_eq!(one("brokered", "fs_delete"), 1);
    let all = mounts(&[
        mount("~/code/myproject", "/workspace/p", "rw"),
        mount("~/code/other", "/workspace/o", "staged"),
        mount("~/Documents/research", "/workspace/r", "ro"),
    ]);
    // Every mount is counted, the one that cannot change too.
    assert_eq!(numbers(&f, &all)[..2], [2, 3]);
}

#[test]
fn allowed_host_rules_count_each_rule_of_a_reachable_network() {
    let f = Fixture::new();
    assert_eq!(counts(&f, "")[1], 0);
    assert_eq!(counts(&f, "network:\n  mode: proxy\n")[1], 0);
    // Listed, but with no network: nothing is allowed, whatever the pattern.
    let unreachable = "network:\n  mode: none\n  allow:\n    - host: \"*\"\n  \
                       acknowledge_unrestricted_egress: true\n";
    assert!(
        recap_of(&f, unreachable, 0).contains(", allowed host rules 0, "),
        "{}",
        recap_of(&f, unreachable, 0)
    );
    assert_eq!(
        counts(
            &f,
            "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n    - host: \
             uploads.github.com\n"
        )[1],
        2
    );
}

#[test]
fn credential_grants_count_each_grant_even_of_one_secret() {
    let f = Fixture::new();
    let grant = |host: &str| {
        format!(
            "  - {{name: GITHUB_TOKEN, inject: {{host: {host}, header: Authorization, format: \
             \"Bearer {{value}}\"}}}}\n"
        )
    };
    let net = "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n    - host: \
               uploads.github.com\n";
    assert_eq!(counts(&f, net)[2], 0);
    let one = format!("{net}secrets:\n{}", grant("api.github.com"));
    assert_eq!(counts(&f, &one)[2], 1);
    let two = format!(
        "{net}secrets:\n{}{}",
        grant("api.github.com"),
        grant("uploads.github.com")
    );
    assert_eq!(counts(&f, &two)[2], 2);
}

#[test]
fn shell_runs_unasked_only_under_allow() {
    let f = Fixture::new();
    assert_eq!(counts(&f, &tools("shell"))[3], 0);
    assert_eq!(
        counts(&f, &format!("{}  shell: approve\n", tools("shell")))[3],
        0
    );
    assert_eq!(
        counts(&f, &format!("{}  shell: allow\n", tools("shell")))[3],
        1
    );
    assert_eq!(
        counts(
            &f,
            &format!(
                "{}  shell: allow\n  destructive_requires_approval: false\n  \
                 acknowledge_unapproved: [shell]\n",
                tools("shell")
            )
        )[3],
        1
    );
    assert_eq!(counts(&f, &format!("{}  shell: allow\n", tools("")))[3], 0);
}

#[test]
fn fetch_runs_unasked_whenever_it_is_granted() {
    let f = Fixture::new();
    let net = "network:\n  mode: proxy\n  allow:\n    - host: api.github.com\n";
    assert_eq!(counts(&f, net)[3], 0);
    assert_eq!(counts(&f, &format!("{net}{}", tools("fetch")))[3], 1);
    assert_eq!(
        counts(
            &f,
            &format!("{net}{}  fetch_writes: allow\n", tools("fetch"))
        )[3],
        1
    );
}

#[test]
fn read_and_list_run_unasked_when_a_mount_exists() {
    let f = Fixture::new();
    let ro = mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]);
    for tool in ["fs_read", "fs_list"] {
        assert_eq!(counts(&f, &tools(tool))[3], 0, "{tool}");
        assert_eq!(counts(&f, &format!("{ro}{}", tools(tool)))[3], 1, "{tool}");
    }
    assert_eq!(
        counts(&f, &format!("{ro}{}", tools("fs_read, fs_list")))[3],
        2
    );
}

#[test]
fn write_and_delete_run_unasked_where_no_list_asks_for_everything() {
    let f = Fixture::new();
    let staged = mounts(&[mount("~/code/myproject", "/workspace/p", "staged")]);
    let rw = mounts(&[mount("~/code/myproject", "/workspace/p", "rw")]);
    let ro = mounts(&[mount("~/code/myproject", "/workspace/p", "ro")]);
    for tool in ["fs_write", "fs_delete"] {
        let with = |m: &str| counts(&f, &format!("{m}{}", tools(tool)))[3];
        assert_eq!(with(&rw), 1, "{tool}");
        assert_eq!(with(&staged), 1, "{tool}");
        assert_eq!(with(&ro), 0, "{tool}");
        assert_eq!(with(&brokered(None, None)), 0, "{tool}");
        assert_eq!(
            with(&brokered(Some("[\"**\"]"), Some("[\"**\"]"))),
            0,
            "{tool}"
        );
        assert_eq!(
            with(&brokered(
                Some("[\"drafts/*.md\", \"**\"]"),
                Some("[\"**\"]")
            )),
            0,
            "{tool}"
        );
    }
    let write = |m: &str| counts(&f, &format!("{m}{}", tools("fs_write")))[3];
    let delete = |m: &str| counts(&f, &format!("{m}{}", tools("fs_delete")))[3];
    // Each tool reads its own list.
    assert_eq!(write(&brokered(Some("[]"), None)), 1);
    assert_eq!(delete(&brokered(Some("[]"), None)), 0);
    assert_eq!(write(&brokered(Some("[\"drafts/*.md\"]"), None)), 1);
    assert_eq!(delete(&brokered(None, Some("[]"))), 1);
    assert_eq!(write(&brokered(None, Some("[]"))), 0);
    assert_eq!(delete(&brokered(None, Some("[\"old/*\"]"))), 1);
}

#[test]
fn an_mcp_server_runs_unasked_under_approve_never() {
    let f = Fixture::new();
    let servers = |approve: &str| {
        format!(
            "tools:\n  mcp:\n    - {{name: a, command: [a], approve: {approve}}}\n    - \
             {{name: b, command: [b], approve: never}}\n"
        )
    };
    // Both start at launch, whatever their calls need.
    assert_eq!(numbers(&f, &servers("always"))[4..], [2, 1]);
    assert_eq!(numbers(&f, &servers("never"))[4..], [2, 2]);
}

#[test]
fn every_leg_adds_up() {
    let f = Fixture::new();
    let body = "\
filesystem:
  mounts:
    - {host: \"~/code/myproject\", guest: /workspace/p, mode: rw}
network:
  mode: proxy
  allow:
    - host: api.github.com
tools:
  builtin: [fs_read, fs_list, fs_write, fs_delete, shell, fetch]
  shell: allow
  acknowledge_unapproved: [shell, \"mcp:a\"]
  mcp:
    - {name: a, command: [a], approve: never}
";
    // Six built-in tools and the server; one writable mount, one host rule, no grant.
    assert_eq!(numbers(&f, body), [1, 1, 1, 0, 1, 7]);
}
