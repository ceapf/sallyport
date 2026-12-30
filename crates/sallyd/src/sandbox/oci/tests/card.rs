//! The mounts of an engine on the graphics card: the one device, in the form podman was seen to
//! write it, and the driver's files as plain read-only binds. `verify` refuses the card as a whole
//! until its launch exists (TODO(#116)), so these tests ask `mounts` itself.

use super::super::config::Mount;
use super::super::mounts;
use super::*;

const DXG: &str = "/dev/dxg";
const FIELD: &str = "mounts[/dev/dxg]";

/// The entry Podman 4.9.3 wrote for `--device /dev/dxg` in a rootless container (PROBE_NOTES).
pub(super) fn written() -> Value {
    json!({"destination": DXG, "type": "bind", "source": DXG,
           "options": ["slave", "nosuid", "noexec", "rw", "rbind"]})
}

/// An engine's intent with the device and two of the driver's files.
fn card() -> (Intent, Facts) {
    let (mut i, f) = inference();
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

fn check_mounts(v: &Value, i: &Intent, f: &Facts) -> Result<(), Mismatch> {
    let mounts: Vec<Mount> = serde_json::from_value(v["mounts"].clone()).unwrap();
    mounts::check(&mounts, i, f)
}

/// `edit` of the config podman writes for the card's engine is refused on `field`; returns why.
#[track_caller]
fn refused_card(field: &str, edit: impl FnOnce(&mut Value)) -> String {
    let (i, f) = card();
    let mut v = good(&i, &f);
    edit(&mut v);
    let e = check_mounts(&v, &i, &f).unwrap_err();
    assert_eq!(e.field, field, "{e}");
    e.why
}

/// The device is wanted as podman writes it: a bind of itself with exactly these five options, in
/// any order. Refused: each option missing; `nodev`, with which it could not be opened, and any
/// other option more; another source or type; the mount missing.
#[test]
fn the_cards_device_is_exactly_the_mount_podman_writes_for_it() {
    let (i, f) = card();
    check_mounts(&good(&i, &f), &i, &f).unwrap();
    let mut turned = good(&i, &f);
    mount_mut(&mut turned, DXG)["options"]
        .as_array_mut()
        .unwrap()
        .reverse();
    check_mounts(&turned, &i, &f).unwrap();

    let options = ["slave", "nosuid", "noexec", "rw", "rbind"];
    for missing in options {
        let left: Vec<&str> = options.into_iter().filter(|o| *o != missing).collect();
        let why = refused_card(FIELD, |v| mount_mut(v, DXG)["options"] = json!(left));
        assert_eq!(why, format!("option {missing} missing"));
    }
    for more in ["nodev", "ro", "bind", "rprivate", "dev", "exec", "suid"] {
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
        let e = check_mounts(&good(i, f), i, f).unwrap_err();
        assert_eq!(e.field, FIELD, "{e}");
        e.why
    };
    let elsewhere = "the device outside the card's engine";
    let (i, f) = card();
    let mut processor = i.clone();
    processor.kind = EngineKind::Processor;
    assert_eq!(why(&processor, &f), elsewhere);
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
