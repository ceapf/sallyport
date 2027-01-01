//! The config of an engine on the graphics card: the one device, in the form podman was seen to
//! write it, the driver's files as plain read-only binds, the filter and the image's variables of
//! its kind.

use super::super::mounts;
use super::*;

const DXG: &str = "/dev/dxg";
const FIELD: &str = "mounts[/dev/dxg]";
/// What the card's image declares besides its `PATH`.
const LIBRARIES: &str = "LD_LIBRARY_PATH=/usr/lib/wsl/lib";

/// The options of the device's mount.
const OPTIONS: [&str; 6] = ["rprivate", "bind", "noexec", "nosuid", "dev", "rw"];

/// The entry Podman 4.9.3 wrote for the card's one `--mount` in a rootless container
/// (PROBE_NOTES).
pub(super) fn written() -> Value {
    json!({"destination": DXG, "type": "bind", "source": DXG, "options": OPTIONS})
}

/// An engine's intent with the device and two of the driver's files.
fn card() -> (Intent, Facts) {
    let (mut i, mut f) = inference();
    f.image.env = Some(vec![ENGINE_PATH.into(), LIBRARIES.into()]);
    i.kind = EngineKind::Card;
    i.mounts.push(Wanted::Device);
    for file in [
        "/usr/lib/wsl/lib/libdxcore.so",
        "/usr/lib/wsl/drivers/nv.inf_amd64_1/libcuda.so.1.1",
    ] {
        i.mounts.push(Wanted::Bind {
            host: file.into(),
            guest: file.into(),
            rw: false,
        });
    }
    (i, f)
}

/// The filter and the image's variables follow the kind of engine, both ways: the processor's
/// filter in the card's container is refused, and the card's in the processor's; so is an image
/// for the other kind. `linux.devices` stays an unknown key. Controls: each kind's own config.
#[test]
fn rt_gpu_11_an_engines_filter_and_variables_are_its_kinds() {
    let (i, f) = card();
    check(&good(&i, &f), &i, &f).unwrap();
    let (plain, fp) = inference();
    check(&good(&plain, &fp), &plain, &fp).unwrap();
    for (i, f, other) in [
        (&i, &f, EngineKind::Processor),
        (&plain, &fp, EngineKind::Card),
    ] {
        refused_with("linux.seccomp", i, f, |v| {
            v["linux"]["seccomp"] = seccomp_json(Role::Inference, other);
        });
    }
    let field = "process.env.LD_LIBRARY_PATH";
    let e = check(&good(&i, &fp), &i, &fp).unwrap_err();
    assert_eq!(
        (e.field.as_str(), e.why.as_str()),
        (field, "an engine's image must declare it")
    );
    let e = check(&good(&plain, &f), &plain, &f).unwrap_err();
    assert_eq!(
        (e.field.as_str(), e.why.as_str()),
        (field, "an engine's image may not declare it")
    );
    let mut wider = f.clone();
    wider.image.env = Some(vec![ENGINE_PATH.into(), format!("{LIBRARIES}:/lib")]);
    let e = check(&good(&i, &wider), &i, &wider).unwrap_err();
    assert_eq!(e.field, field);
    for devices in [
        json!([]),
        json!([{"path": DXG, "type": "c", "major": 10, "minor": 258}]),
    ] {
        let mut v = good(&i, &f);
        v["linux"]["devices"] = devices;
        check(&v, &i, &f).unwrap_err();
    }
}

/// The twenty rules for `ioctl` are compared by content: action, answer, argument, mask, number
/// and order; one missing or one more is refused.
#[test]
fn the_cards_filter_is_compared_rule_by_rule() {
    let (i, f) = card();
    let rules = |v: &Value| v["linux"]["seccomp"]["syscalls"].as_array().unwrap().len();
    let last = rules(&good(&i, &f)) - 1;
    let rule = |v: &Value, n: usize| v["linux"]["seccomp"]["syscalls"][n].clone();
    let config = good(&i, &f);
    assert_eq!(rule(&config, last)["errnoRet"], 25);
    assert_eq!(rule(&config, last - 19)["names"], json!(["ioctl"]));
    let refused = |what: &str, edit: &dyn Fn(&mut Vec<Value>)| {
        let mut v = config.clone();
        edit(v["linux"]["seccomp"]["syscalls"].as_array_mut().unwrap());
        let e = check(&v, &i, &f).unwrap_err();
        assert_eq!(e.field, "linux.seccomp", "{what}");
    };
    refused("the init's rule missing", &|r| drop(r.pop()));
    refused("38 in place of 25", &|r| r[last]["errnoRet"] = json!(38));
    refused("no answer of its own", &|r| {
        r[last].as_object_mut().unwrap().remove("errnoRet").unwrap();
    });
    refused("the init's call made", &|r| {
        r[last]["action"] = json!("SCMP_ACT_ALLOW")
    });
    refused("a call missing", &|r| drop(r.remove(last - 1)));
    refused("another number", &|r| {
        r[last - 1]["args"][0]["valueTwo"] = json!(0xc00c_474a_u64)
    });
    refused("another mask", &|r| {
        r[last - 1]["args"][0]["value"] = json!(0xffff_fff0_u64)
    });
    refused("another argument", &|r| {
        r[last - 1]["args"][0]["index"] = json!(2)
    });
    refused("no condition", &|r| r[last - 1]["args"] = json!([]));
    refused("a call more", &|r| {
        let mut more = r[last - 1].clone();
        more["args"][0]["valueTwo"] = json!(0x5401);
        r.push(more);
    });
    refused("another order", &|r| r.swap(last - 1, last - 2));
}

/// `edit` of the config podman writes for the card's engine is refused on `field`; returns why.
#[track_caller]
fn refused_card(field: &str, edit: impl FnOnce(&mut Value)) -> String {
    let (i, f) = card();
    let mut v = good(&i, &f);
    edit(&mut v);
    let e = check(&v, &i, &f).unwrap_err();
    assert_eq!(e.field, field, "{e}");
    e.why
}

/// `linux.rootfsPropagation`, which podman writes for a `--device`, stays an unknown key for the
/// card's engine too, whatever its value.
#[test]
fn a_root_with_a_propagation_of_its_own_is_refused_on_the_card() {
    let (i, f) = card();
    check(&good(&i, &f), &i, &f).unwrap();
    for value in ["rslave", "private", "shared"] {
        let mut v = good(&i, &f);
        v["linux"]["rootfsPropagation"] = json!(value);
        let e = check(&v, &i, &f).unwrap_err();
        assert_eq!(e.field, "linux", "{value}: {e}");
        assert!(e.why.contains("rootfsPropagation"), "{value}: {e}");
    }
}

/// The device is wanted as podman writes it: a bind of itself with exactly these six options, in
/// any order. Refused: each option missing; `nodev`, with which it could not be opened, and any
/// other option more; what podman writes for a `--device`; another source or type; the mount
/// missing.
#[test]
fn rt_gpu_03_the_cards_device_is_exactly_the_mount_podman_writes_for_it() {
    let (i, f) = card();
    check(&good(&i, &f), &i, &f).unwrap();
    let mut turned = good(&i, &f);
    mount_mut(&mut turned, DXG)["options"]
        .as_array_mut()
        .unwrap()
        .reverse();
    check(&turned, &i, &f).unwrap();

    for missing in OPTIONS {
        let left: Vec<&str> = OPTIONS.into_iter().filter(|o| *o != missing).collect();
        let why = refused_card(FIELD, |v| mount_mut(v, DXG)["options"] = json!(left));
        assert_eq!(why, format!("option {missing} missing"));
    }
    let by_device = json!(["slave", "nosuid", "noexec", "rw", "rbind"]);
    let why = refused_card(FIELD, |v| mount_mut(v, DXG)["options"] = by_device);
    assert_eq!(why, "option rbind not intended");
    for more in [
        "nodev", "ro", "rbind", "slave", "rslave", "shared", "rshared", "exec", "suid",
    ] {
        let why = refused_card(FIELD, |v| {
            let options = mount_mut(v, DXG)["options"].as_array_mut().unwrap();
            options.push(json!(more));
        });
        assert_eq!(why, format!("option {more} not intended"));
    }
    for source in ["/dev/kvm", "/dev", "/dev/dxg/", "/h/dxg"] {
        let why = refused_card(FIELD, |v| mount_mut(v, DXG)["source"] = json!(source));
        assert_eq!(why, "not the source intended", "{source}");
    }
    let why = refused_card(FIELD, |v| mount_mut(v, DXG)["type"] = json!("devtmpfs"));
    assert_eq!(why, "not the type intended");
    let why = refused_card(FIELD, |v| {
        let mounts = v["mounts"].as_array_mut().unwrap();
        mounts.retain(|m| m["destination"] != DXG);
    });
    assert_eq!(why, "missing");
}

/// No second device: not the same one again, not at another place, and no other one beside it.
#[test]
fn a_second_device_is_refused() {
    let push = |v: &mut Value, dest: &str, source: &str| {
        let mut m = written();
        m["destination"] = json!(dest);
        m["source"] = json!(source);
        v["mounts"].as_array_mut().unwrap().push(m);
    };
    let why = refused_card(FIELD, |v| push(v, DXG, DXG));
    assert_eq!(why, "mounted twice");
    let why = refused_card("mounts[/dev/dxg0]", |v| push(v, "/dev/dxg0", DXG));
    assert_eq!(why, "not intended");
    let why = refused_card("mounts[/dev/kvm]", |v| push(v, "/dev/kvm", "/dev/kvm"));
    assert_eq!(why, "not intended");
}

/// The driver's files are held to today's form of a read-only bind, `nodev` in it.
#[test]
fn a_file_of_the_driver_is_a_plain_read_only_bind() {
    let file = "/usr/lib/wsl/lib/libdxcore.so";
    let field = "mounts[/usr/lib/wsl/lib/libdxcore.so]";
    let why = refused_card(field, |v| {
        mount_mut(v, file)["options"] = json!(["rw", "nosuid", "nodev", "bind", "rprivate"]);
    });
    assert_eq!(why, "option rw not intended");
    let why = refused_card(field, |v| {
        mount_mut(v, file)["options"] = json!(["ro", "nosuid", "bind", "rprivate"]);
    });
    assert_eq!(why, "option nodev missing");
}

/// The card's engine has the device exactly once, and nothing else may be meant to have it: not
/// another role, whatever its kind says, and not an engine on the processor. It is one of the
/// paths the mount-link probe walks, and only then.
#[test]
fn only_the_cards_engine_is_meant_to_have_the_device_and_has_it_once() {
    let why = |i: &Intent, f: &Facts| {
        let e = check(&good(i, f), i, f).unwrap_err();
        assert_eq!(e.field, FIELD, "{e}");
        e.why
    };
    let elsewhere = "the device outside the card's engine";
    let (i, f) = card();
    let mut processor = i.clone();
    processor.kind = EngineKind::Processor;
    assert_eq!(why(&processor, &inference().1), elsewhere);
    for mut other in [intent(), harness()] {
        for kind in [EngineKind::Processor, EngineKind::Card] {
            other.kind = kind;
            other.mounts.push(Wanted::Device);
            let role = other.role;
            assert_eq!(why(&other, &facts()), elsewhere, "{role:?} {kind:?}");
            other.mounts.pop();
        }
    }
    let once = "the card's engine has the device exactly once";
    let mut without = i.clone();
    without.mounts.retain(|m| *m != Wanted::Device);
    assert_eq!(why(&without, &f), once);
    let mut twice = i.clone();
    twice.mounts.push(Wanted::Device);
    assert_eq!(why(&twice, &f), once);

    let walked = |i: &Intent| mounts::destinations(i).iter().any(|d| d == DXG);
    let mut paths = mounts::destinations(&i);
    paths.sort();
    let keys: Vec<String> = mounts::wanted(&i, &f).unwrap().into_keys().collect();
    assert_eq!(paths, keys, "each path once, and no other");
    assert!(walked(&i));
    assert!(!walked(&inference().0));
}
