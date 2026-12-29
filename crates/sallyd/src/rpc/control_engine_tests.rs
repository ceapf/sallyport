//! A create that names a model of the library: what its start is given, what each refusal before
//! the start is recorded as, and a client that leaves while the model is checked.

use std::os::unix::fs::PermissionsExt as _;

use sally_core::config::GpuConfig;
use sally_core::library::{Entry, LibraryError};
use sally_core::model::hash::Digest;

use sally_proto::MAX_TASK_BYTES;

use super::*;
use crate::hf::testkit::{gguf, gguf_of, gguf_sized, sha};
use crate::rpc::testkit::gpu;
use crate::sandbox::EngineKind;

/// Bytes of a model whose hash takes long enough for a client to leave during it. Twice as many
/// bring the tests that store one near the mutation runs' slow limit on a busy machine.
const LARGE: usize = 32 << 20;
/// How long a test gives a create that would do more than it may to do it.
const GRACE: Duration = Duration::from_millis(100);

/// Stores `bytes` in `f`'s library: its digest and its templates' digest.
pub(super) fn stored(f: &Fx, bytes: &[u8]) -> (Digest, Digest) {
    let path = f.scratch.0.join("model.gguf");
    std::fs::write(&path, bytes).unwrap();
    let mut lib = f.control.p.library.lock().unwrap();
    let entry = lib.import_file(&path, None, |_: &Entry| true).unwrap();
    let templates = lib.inspect(entry.digest()).unwrap();
    let templates = templates.templates_digest().clone();
    (entry.digest().clone(), templates)
}

/// The blob of model `d`.
fn blob(f: &Fx, d: &Digest) -> PathBuf {
    let blobs = f.scratch.0.join("state/library/blobs/sha256");
    blobs.join(d.as_hex())
}

/// A create of the model `m` (its digest and its templates') with `more` under the manifest's
/// `model`, after its `ref`.
pub(super) fn create(m: &(Digest, Digest), reference: &str, more: &str) -> Value {
    let manifest = format!(
        "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: {reference}\n{more}"
    );
    json!({"manifest": manifest, "model": {
        "kind": "library", "digest": m.0.as_hex(), "templates": m.1.as_hex(),
    }})
}

/// [`fx`] of a user whose `config.toml` holds `gpu`.
fn fx_card(tag: &str, gpu: GpuConfig) -> Fx {
    let mut f = fx(tag);
    Arc::get_mut(&mut f.control).unwrap().p.gpu = gpu;
    f
}

/// The detail of a refusal.
fn detail_of(reply: &Value) -> &str {
    reply["error"]["data"]["detail"].as_str().unwrap()
}

/// Whether model `d` can be removed: no hand-off of it is left. Its gate refuses, so it stays.
fn is_free(f: &Fx, d: &Digest) -> bool {
    free_in(&f.control.p.library, d)
}

/// [`is_free`], of the library itself.
fn free_in(library: &SharedLibrary, d: &Digest) -> bool {
    let lib = &mut *library.lock().unwrap();
    match lib.remove(d, |_: &Entry| false) {
        Err(LibraryError::InUse(_)) => false,
        Err(LibraryError::NotRecorded(_)) => true,
        r => panic!("{r:?}"),
    }
}

/// Whether model `d` could be removed as each refusal's entry began to be written, in order.
fn free_at_refusals(f: &Fx, d: &Digest) -> Arc<StdMutex<Vec<bool>>> {
    let seen = Arc::<StdMutex<Vec<bool>>>::default();
    let (told, library, d) = (
        Arc::clone(&seen),
        Arc::clone(&f.control.p.library),
        d.clone(),
    );
    *f.sink.on_append.lock().unwrap() = Some(Box::new(move |event| {
        if ["model.refuse", "session.refuse"].contains(&event) {
            told.lock().unwrap().push(free_in(&library, &d));
        }
    }));
    seen
}

/// Waits until a hand-off of model `d` holds its loan: its hash runs.
async fn until_hashed(f: &Fx, d: &Digest) {
    let begun = std::time::Instant::now();
    while is_free(f, d) {
        assert!(begun.elapsed() < STORE_WAIT, "never hashed");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// How long a whole create of model `m` takes, nearly all of it the hash; its loan is given back.
async fn whole_create(f: &Fx, m: &(Digest, Digest)) -> Duration {
    let mut w = f.connect_storing();
    let begun = std::time::Instant::now();
    let r = w.call("sessions.create", create(m, "any", "")).await;
    let took = begun.elapsed();
    assert_eq!(r["result"]["id"], json!("s-new"), "control: {r}");
    f.fake.models.lock().unwrap().clear();
    took
}

/// The start is given the model handed off, the image of `images.lock`, the manifest's context
/// (its default is above the model's own, which it is lowered to) with the memory for that very
/// context, and this small host's processors less one. The request names both hashes.
#[tokio::test]
async fn a_create_with_a_model_starts_its_engine() {
    let f = fx("engine-start");
    let m = stored(&f, &gguf("start"));
    let mut w = f.connect_storing();
    for (more, context) in [("", 4096), ("  context: 512\n", 512)] {
        let r = w.call("sessions.create", create(&m, "any", more)).await;
        assert_eq!(r["result"]["id"], json!("s-new"), "{r}");
        let start = f.fake.models.lock().unwrap().pop().unwrap();
        assert_eq!(start.model.entry().digest(), &m.0);
        assert_eq!(start.model.templates_digest(), &m.1);
        assert_eq!(start.image.image().as_str(), ENGINE);
        assert_eq!(start.size.context, context);
        // Its file, 2 layers of 4 wide key and value rows for 2 heads, and the margin.
        let cache = u64::from(context) * 2 * 2 * (4 + 4) * 2;
        let file = start.model.entry().size();
        assert_eq!(start.size.memory, file + cache + (1 << 30));
        assert_eq!(start.cpus.millis(), 7_000);
        assert_eq!(start.limits, crate::llm::engine::Limits::default());
    }
    assert_eq!(f.events(), ["rpc.request"; 2]);
    let request = f.sink.last("rpc.request");
    assert_eq!(request["digest"], json!(m.0.as_hex()));
    assert_eq!(request["templates"], json!(m.1.as_hex()));
    assert!(request.get("script_bytes").is_none(), "{request}");
    assert_eq!(*f.fake.scripts.lock().unwrap(), [None, None]);
}

/// A model given as an array of what its members hold is not admitted, of either kind: each is
/// named. Control: the same script, named, is.
#[tokio::test]
async fn a_model_is_given_by_its_members_names_only() {
    let f = fx("engine-array");
    let hash = "a".repeat(64);
    let script = "{\"content\": \"hi\"}\n";
    let mut w = f.connect();
    for model in [
        json!(["library", hash, hash]),
        json!(["scripted", script, true]),
    ] {
        let p = json!({"manifest": MANIFEST, "model": model});
        let r = w.call("sessions.create", p).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{r}");
    }
    assert_eq!(f.events(), ["rpc.deny"; 2]);
    let model = json!({"kind": "scripted", "script": script, "driven": true});
    let p = json!({"manifest": MANIFEST, "model": model});
    let r = w.call("sessions.create", p).await;
    assert_eq!(r["result"]["id"], json!("s-new"), "control: {r}");
}

/// A hash that is not 64 lowercase hex digits is no create: not admitted, nothing looked up.
#[tokio::test]
async fn a_model_named_by_no_digest_is_not_admitted() {
    let f = fx("engine-hex");
    let good = "a".repeat(64);
    let mut w = f.connect();
    for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
        for (digest, templates) in [(bad, good.as_str()), (good.as_str(), bad)] {
            let model = json!({"kind": "library", "digest": digest, "templates": templates});
            let p = json!({"manifest": MANIFEST, "model": model});
            let r = w.call("sessions.create", p).await;
            assert_eq!(r["error"]["code"], json!(-32602), "{bad:?}: {r}");
        }
    }
    assert_eq!(f.events(), ["rpc.deny"; 10]);
}

/// What the manifest asks for and no engine is: refused before the model is looked at, which the
/// library does not even have here. Control: with `any` the library is asked.
#[tokio::test]
async fn a_manifest_no_engine_can_serve_is_refused_before_the_hash() {
    let f = fx("engine-unserved");
    let m = (sha(b"absent"), sha(b"templates"));
    let own = format!("library://{}", m.0.as_hex());
    let mut w = f.connect();
    for (reference, more, why, detail) in [
        (
            "any",
            "  gpu_layers: 5\n",
            "gpu-unsupported",
            "a number above 0",
        ),
        (
            "any",
            "  gpu_layers: all\n",
            "gpu-unsupported",
            "[gpu] memory",
        ),
        ("library://granite", "", "model-ref", "neither any nor"),
    ] {
        let r = w.call("sessions.create", create(&m, reference, more)).await;
        assert_eq!(reason(&r), why, "{r}");
        assert!(detail_of(&r).contains(detail), "{r}");
        let refused = f.sink.last("session.refuse");
        assert_eq!(refused["method"], json!("sessions.create"));
        assert_eq!(refused["reason"], json!(why));
        assert_eq!(refused["detail"], json!(detail_of(&r)));
        assert_eq!(refused["client"], client());
    }
    assert_eq!(
        f.events()[1..],
        [
            "session.refuse",
            "rpc.request",
            "session.refuse",
            "rpc.request",
            "session.refuse"
        ]
    );
    for (reference, more) in [("any", "  gpu_layers: 0\n"), (own.as_str(), "")] {
        let r = w.call("sessions.create", create(&m, reference, more)).await;
        assert_eq!(reason(&r), "not_found", "control: {r}");
    }
    assert!(f.fake.started.lock().unwrap().is_empty());
}

/// What a manifest asks of the graphics card is refused for every create, whatever its model: the
/// launch's summary says that a number is, and a session without a model of the library has none to
/// run there, though the user's settings give the card to one. Each is one entry with its own
/// detail, and nothing starts. Control: `auto` and 0 start the same creates.
#[tokio::test]
async fn a_create_without_a_library_model_is_refused_the_card_too() {
    const NUMBER: &str = "model.gpu_layers: a number above 0 is not supported: auto and 0 are the \
                          processor, all is the graphics card";
    const NO_MODEL: &str = "model.gpu_layers: this session has no model of the library to run on \
                            the graphics card";
    let script = json!({"kind": "scripted", "script": "{\"content\": \"hi\"}\n", "driven": true});
    let ask = |layers: &str, model: &Value| {
        let manifest = format!("{MANIFEST}  gpu_layers: {layers}\n");
        json!({"manifest": manifest, "model": model})
    };
    for (n, set) in [
        GpuConfig::default(),
        gpu(Some(8 << 30), &[&sha(b"a model")]),
    ]
    .into_iter()
    .enumerate()
    {
        let f = fx_card(&format!("engine-card-alone-{n}"), set);
        let mut w = f.connect();
        for model in [json!(null), script.clone()] {
            for (layers, detail) in [("5", NUMBER), ("1", NUMBER), ("all", NO_MODEL)] {
                let r = w.call("sessions.create", ask(layers, &model)).await;
                assert_eq!(reason(&r), "gpu-unsupported", "{n}, {layers}, {model}: {r}");
                assert_eq!(detail_of(&r), detail, "{n}, {layers}, {model}");
                let refused = f.sink.last("session.refuse");
                assert_eq!(refused["detail"], json!(detail), "{n}, {layers}, {model}");
                assert_eq!(refused["client"], client());
            }
            assert!(f.fake.started.lock().unwrap().is_empty(), "{n}, {model}");
            for layers in ["0", "auto"] {
                let r = w.call("sessions.create", ask(layers, &model)).await;
                assert_eq!(r["result"]["id"], json!("s-new"), "control: {layers}: {r}");
            }
            f.fake.started.lock().unwrap().clear();
        }
        let refusals = f.events().iter().filter(|e| *e == "session.refuse").count();
        assert_eq!(refusals, 6, "{n}");
    }
}

/// `all` for a model of the library is refused by the user's settings before the model is looked
/// at, which the library does not even have here, and before the engine's image, which is not there
/// either: without a memory, whatever the list, and then for a model that is not on the list, also
/// when its `model.ref` is wrong too. Control: with a memory and the model on the list the image is
/// asked for, and with one the library.
#[tokio::test]
async fn rt_gpu_12_the_card_is_refused_by_the_settings_before_the_hash() {
    let m = (sha(b"absent"), sha(b"templates"));
    let other = sha(b"another model");
    let all = "  gpu_layers: all\n";
    for (n, (set, reference, why, detail)) in [
        (gpu(None, &[]), "any", "gpu-unsupported", "[gpu] memory"),
        (gpu(None, &[&m.0]), "any", "gpu-unsupported", "[gpu] memory"),
        (gpu(Some(1), &[]), "any", "gpu-model", "[gpu] models"),
        (gpu(Some(1), &[&other]), "any", "gpu-model", "[gpu] models"),
        (
            gpu(Some(1), &[&other]),
            "library://granite",
            "gpu-model",
            "[gpu] models",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = fx_card(&format!("engine-card-set-{n}"), set);
        Arc::get_mut(&mut f.control).unwrap().p.card_engine = None;
        let p = create(&m, reference, all);
        let r = f.connect().call("sessions.create", p).await;
        assert_eq!(reason(&r), why, "{n}: {r}");
        assert!(detail_of(&r).contains(detail), "{n}: {r}");
        assert_eq!(f.events(), ["rpc.request", "session.refuse"], "{n}");
        assert_eq!(
            f.sink.last("session.refuse"),
            json!({"method": "sessions.create", "reason": why, "detail": detail_of(&r),
                   "client": client()})
        );
        assert!(f.fake.started.lock().unwrap().is_empty(), "{n}");
    }
    for (image, why) in [(None, "no-default-image"), (card_engine(), "not_found")] {
        let mut f = fx_card("engine-card-set", gpu(Some(1), &[&other, &m.0]));
        Arc::get_mut(&mut f.control).unwrap().p.card_engine = image;
        let p = create(&m, "any", all);
        let r = f.connect().call("sessions.create", p).await;
        assert_eq!(reason(&r), why, "control: {r}");
    }
}

/// Each kind of engine has an image of its own, and neither stands in for the other: without its
/// own a create is refused before the model is looked at, and the text says what to run. Control:
/// with its own alone, the library is asked.
#[tokio::test]
async fn an_engine_never_gets_the_other_kinds_image() {
    let m = (sha(b"absent"), sha(b"templates"));
    for (layers, card, detail) in [
        ("auto", false, "no inference image: build and install"),
        ("all", true, "no inference-gpu image: run `make images-gpu`"),
    ] {
        for (own, why) in [(false, "no-default-image"), (true, "not_found")] {
            let mut f = fx_card("engine-kinds", gpu(Some(1), &[&m.0]));
            let p = &mut Arc::get_mut(&mut f.control).unwrap().p;
            if card == own {
                p.engine = None;
            } else {
                p.card_engine = None;
            }
            let more = format!("  gpu_layers: {layers}\n");
            let asked = create(&m, "any", &more);
            let r = f.connect().call("sessions.create", asked).await;
            assert_eq!(reason(&r), why, "{layers}: {r}");
            assert!(own || detail_of(&r).contains(detail), "{layers}: {r}");
        }
    }
}

/// A listed model that needs exactly `[gpu] memory` is started on the card, in the card's image,
/// with what its engine on the processor would get. One that needs a byte more is refused as unfit,
/// naming that setting: it is not started on the processor instead. Above the host's share too, the
/// text names no setting. Each refusal is one entry, nothing starts, and the model is free again
/// before the entry is written. Control: `auto` starts the same model on the processor, whatever
/// the settings.
#[tokio::test]
async fn rt_gpu_08_a_listed_model_is_started_on_the_card_within_its_memory() {
    let bytes = gguf("card");
    // A host's share is 12 GiB here, and this one needs 13.
    let large = gguf_sized(
        "card-large",
        &[
            ("llama.block_count", 3 << 15),
            ("llama.embedding_length", 8),
            ("llama.attention.head_count", 2),
            ("llama.context_length", 4096),
        ],
    );
    let f = fx_card("engine-card-auto", gpu(Some(1), &[]));
    let m = stored(&f, &bytes);
    let p = create(&m, "any", "  gpu_layers: auto\n");
    let r = f.connect_storing().call("sessions.create", p).await;
    assert_eq!(r["result"]["id"], json!("s-new"), "control: {r}");
    let plain = f.fake.models.lock().unwrap().pop().unwrap();
    assert_eq!(plain.kind, EngineKind::Processor);
    assert_eq!(plain.image.image().as_str(), ENGINE);
    let estimate = plain.size.memory;

    let f = fx_card("engine-card-start", gpu(Some(estimate), &[&m.0]));
    let m = stored(&f, &bytes);
    let p = create(&m, "any", "  gpu_layers: all\n");
    let r = f.connect_storing().call("sessions.create", p).await;
    assert_eq!(r["result"]["id"], json!("s-new"), "{r}");
    assert_eq!(f.events(), ["rpc.request"]);
    let start = f.fake.models.lock().unwrap().pop().unwrap();
    assert_eq!(start.kind, EngineKind::Card);
    assert_eq!(start.image.image().as_str(), CARD_ENGINE);
    assert_eq!(start.model.entry().digest(), &m.0);
    assert_eq!((start.size, start.cpus), (plain.size, plain.cpus));

    let above = format!(
        "model-unfit: the engine needs {estimate} bytes, above the {} of [gpu] memory in \
         config.toml",
        estimate - 1
    );
    for (n, (bytes, memory, detail)) in [
        (&bytes, estimate - 1, above.as_str()),
        (&large, 1, "above the bound of 12884901888"),
    ]
    .into_iter()
    .enumerate()
    {
        let digest = sha(bytes);
        let f = fx_card(
            &format!("engine-card-fit-{n}"),
            gpu(Some(memory), &[&digest]),
        );
        let m = stored(&f, bytes);
        let free = free_at_refusals(&f, &m.0);
        let p = create(&m, "any", "  gpu_layers: all\n");
        let r = f.connect_storing().call("sessions.create", p).await;
        assert_eq!(reason(&r), "model-unfit", "{n}: {r}");
        assert!(detail_of(&r).ends_with(detail), "{n}: {r}");
        assert_eq!(f.events(), ["rpc.request", "model.refuse"], "{n}");
        assert_eq!(
            f.sink.last("model.refuse"),
            json!({"method": "sessions.create", "reason": "model-unfit",
                   "digest": m.0.as_hex(), "client": client()}),
            "{n}"
        );
        assert!(f.fake.started.lock().unwrap().is_empty(), "{n}");
        assert!(f.fake.models.lock().unwrap().is_empty(), "{n}");
        assert_eq!(*free.lock().unwrap(), [true], "{n}: in use at the entry");
    }
}

/// Without an inference image nothing can run the model, so it is not hashed.
#[tokio::test]
async fn a_create_with_a_model_needs_an_inference_image() {
    let mut f = fx("engine-image");
    Arc::get_mut(&mut f.control).unwrap().p.engine = None;
    let m = (sha(b"absent"), sha(b"templates"));
    let r = f
        .connect()
        .call("sessions.create", create(&m, "any", ""))
        .await;
    assert_eq!(reason(&r), "no-default-image", "{r}");
    assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
}

/// `create` of model `m` bound to its connection, with `harness` as its member of that name.
pub(super) fn with_harness(m: &(Digest, Digest), harness: Value) -> Value {
    let mut p = create(m, "any", "");
    p["harness"] = harness;
    p["lifetime"] = json!("connection");
    p
}

/// A create asks for a harness by its task: without one, with one that is blank, holds a NUL or is
/// a byte too long, with another member, as an array (which serde takes for the object) or as any
/// other value it is not admitted, and nothing of it is recorded or started: the denial has none of
/// its text. The request says that one was asked for and the task's size, and the start is given it
/// with the model.
/// Control: absent, or `null`, asks for none, and the request then says nothing of it.
#[tokio::test]
async fn a_harness_is_asked_for_by_its_task() {
    let f = fx("engine-harness");
    let m = stored(&f, &gguf("harness"));
    let mut w = f.connect_storing();
    let most = "\u{e9}".repeat(MAX_TASK_BYTES / 2);
    let bad = [
        json!([]),
        json!(["words"]),
        json!(true),
        json!("words"),
        json!(1),
        json!({}),
        json!({"task": null}),
        json!({"task": ""}),
        json!({"task": " \n"}),
        json!({"task": "words\0b"}),
        json!({"task": format!("{most}x")}),
        json!({"task": "words", "x": 1}),
    ];
    for (i, harness) in bad.iter().enumerate() {
        let p = with_harness(&m, harness.clone());
        let r = w.call("sessions.create", p).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{i}: {r}");
    }
    assert_eq!(f.events(), vec!["rpc.deny"; bad.len()]);
    for (i, row) in f.sink.rows().iter().enumerate() {
        let said = format!("{} {}", row.args, row.debug);
        assert!(!said.contains("words") && !said.contains('\u{e9}'), "{i}");
    }
    assert!(f.fake.models.lock().unwrap().is_empty());

    for (i, (p, asked)) in [
        (with_harness(&m, json!({"task": "words"})), Some("words")),
        (with_harness(&m, json!({"task": most})), Some(most.as_str())),
        (with_harness(&m, json!(null)), None),
        (create(&m, "any", ""), None),
    ]
    .into_iter()
    .enumerate()
    {
        let r = w.call("sessions.create", p).await;
        assert_eq!(r["result"]["id"], json!("s-new"), "{i}: {r}");
        let start = f.fake.models.lock().unwrap().pop().unwrap();
        let task = start.harness.as_ref().map(|h| h.task.text());
        assert_eq!(task, asked, "{i}");
        // A connection with a harness is served nothing else until its session has ended.
        if asked.is_some() {
            w = f.connect_storing();
        }
        let said = f.sink.last("rpc.request");
        let of = |member: &str| said.get(member).cloned();
        assert_eq!(of("harness"), asked.map(|_| json!(true)), "{i}");
        assert_eq!(of("task_bytes"), asked.map(|t| json!(t.len())), "{i}");
        // No text, and no plain hash, which would confirm a guess of it (RT-SEC-07).
        let hash = asked.map(|t| sha(t.as_bytes()).as_hex().to_owned());
        for told in [Some("words".to_owned()), hash].into_iter().flatten() {
            assert!(!said.to_string().contains(&told), "{i}");
        }
    }
}

/// A create with a harness that is not bound to its connection is not admitted: nobody would be
/// there for what the harness says. Control: the same create bound is started, and so is the
/// unbound one without its harness.
#[tokio::test]
async fn a_harness_needs_a_session_bound_to_its_connection() {
    let f = fx("engine-harness-bound");
    let m = stored(&f, &gguf("harness"));
    let mut w = f.connect_storing();
    let bound = with_harness(&m, json!({"task": "t"}));
    let mut unbound = bound.clone();
    unbound.as_object_mut().unwrap().remove("lifetime");
    let r = w.call("sessions.create", unbound.clone()).await;
    assert_eq!(r["error"]["code"], json!(-32602), "{r}");
    assert_eq!(f.events(), ["rpc.deny"]);
    assert!(f.fake.models.lock().unwrap().is_empty());

    unbound.as_object_mut().unwrap().remove("harness");
    // The bound one last: its connection is served nothing else while the harness runs.
    for p in [unbound, bound] {
        let r = w.call("sessions.create", p).await;
        assert_eq!(r["result"]["id"], json!("s-new"), "control: {r}");
    }
}

/// A harness needs a model of the library: beside a script, driven or not, or no model, it is not
/// admitted, and nothing is started. Control: each of these is, or is refused for its own reason,
/// without the harness.
#[tokio::test]
async fn a_harness_beside_no_model_of_the_library_is_not_admitted() {
    let f = fx("engine-harness-alone");
    let mut w = f.connect();
    let scripted = |driven| {
        let script = "{\"content\": \"hi\"}\n";
        json!({"kind": "scripted", "script": script, "driven": driven})
    };
    for (model, alone) in [
        (json!(null), None),
        (scripted(true), None),
        (scripted(false), Some("scripted-not-driven")),
    ] {
        let mut p = json!({
            "manifest": MANIFEST, "model": model, "harness": {"task": "t"},
            "lifetime": "connection",
        });
        let r = w.call("sessions.create", p.clone()).await;
        assert_eq!(r["error"]["code"], json!(-32602), "{model}: {r}");
        assert_eq!(f.events().last().unwrap(), "rpc.deny", "{model}");
        assert!(f.fake.started.lock().unwrap().is_empty(), "{model}");

        p.as_object_mut().unwrap().remove("harness");
        let r = w.call("sessions.create", p).await;
        match alone {
            None => assert_eq!(r["result"]["id"], json!("s-new"), "control: {r}"),
            Some(why) => assert_eq!(reason(&r), why, "control: {r}"),
        }
        f.fake.started.lock().unwrap().clear();
    }
}

/// A harness no image is there for, neither the manifest's nor the bundled one, is refused before
/// the model is hashed, which the library does not even have here. Control: with either image, and
/// without the harness, the library is asked.
#[tokio::test]
async fn a_create_with_a_harness_needs_a_harness_image() {
    let mut f = fx("engine-harness-image");
    let m = (sha(b"absent"), sha(b"templates"));
    let own = format!("harness:\n  image: ghcr.io/x/h@sha256:{}\n", "c".repeat(64));
    let mut named = with_harness(&m, json!({"task": "t"}));
    let text = format!("{}{own}", named["manifest"].as_str().unwrap());
    named["manifest"] = json!(text);

    let bundled = fx("engine-harness-bundled");
    let mut w = bundled.connect();
    let asked = || with_harness(&m, json!({"task": "t"}));
    let r = w.call("sessions.create", asked()).await;
    assert_eq!(reason(&r), "not_found", "control: {r}");

    Arc::get_mut(&mut f.control).unwrap().p.harness = None;
    let mut w = f.connect();
    let r = w.call("sessions.create", asked()).await;
    assert_eq!(reason(&r), "no-default-image", "{r}");
    assert_eq!(f.events(), ["rpc.request", "session.refuse"]);
    for p in [named, create(&m, "any", "")] {
        let r = w.call("sessions.create", p).await;
        assert_eq!(reason(&r), "not_found", "control: {r}");
    }
    assert!(f.fake.started.lock().unwrap().is_empty());
}

/// Every refusal of the hand-off is one `model.refuse` naming the check, the model asked for and
/// the client: no session entry, no start, and no use of the model left.
#[tokio::test]
async fn a_refused_hand_off_is_one_entry_naming_its_check() {
    /// What is done to the stored model before the create.
    type Spoil = fn(&Fx, &mut (Digest, Digest));
    let changed: Spoil = |f, m| {
        let blob = blob(f, &m.0);
        let mode = |m| std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(m)).unwrap();
        let mut bytes = std::fs::read(&blob).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        mode(0o644);
        std::fs::write(&blob, bytes).unwrap();
        mode(0o444);
    };
    let linked: Spoil = |f, m| {
        std::fs::hard_link(blob(f, &m.0), f.scratch.0.join("second")).unwrap();
    };
    let unlisted: Spoil = |_, m| m.0 = sha(b"another model");
    let other_templates: Spoil = |_, m| m.1 = sha(b"another template");
    let kept: Spoil = |_, _| {};
    let layers = |n| ("llama.block_count", n);
    let (wide, heads) = (
        ("llama.embedding_length", 8),
        ("llama.attention.head_count", 2),
    );
    let trained = |n| ("llama.context_length", n);
    for (n, (sized, spoil, why)) in [
        (
            vec![layers(2), wide, heads, trained(4096)],
            changed,
            "blob_hash_mismatch",
        ),
        (
            vec![layers(2), wide, heads, trained(4096)],
            linked,
            "blob_linked",
        ),
        (
            vec![layers(2), wide, heads, trained(4096)],
            unlisted,
            "not_found",
        ),
        (
            vec![layers(2), wide, heads, trained(4096)],
            other_templates,
            "templates_mismatch",
        ),
        // No training context, a zero one, and 13 GiB on a host of 16: more than three quarters
        // of it, and less than all.
        (vec![layers(2), wide, heads], kept, "model-unfit"),
        (
            vec![layers(2), wide, heads, trained(0)],
            kept,
            "model-unfit",
        ),
        (
            vec![layers(3 << 15), wide, heads, trained(4096)],
            kept,
            "model-unfit",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let f = fx(&format!("engine-refused-{n}"));
        let imported = stored(&f, &gguf_sized("refused", &sized));
        let mut m = imported.clone();
        spoil(&f, &mut m);
        let free = free_at_refusals(&f, &imported.0);
        let r = f
            .connect()
            .call("sessions.create", create(&m, "any", ""))
            .await;
        assert_eq!(reason(&r), why, "{n}: {r}");
        assert_eq!(f.events(), ["rpc.request", "model.refuse"], "{n}");
        assert_eq!(
            f.sink.last("model.refuse"),
            json!({"method": "sessions.create", "reason": why, "digest": m.0.as_hex(),
                   "client": client()})
        );
        assert!(f.fake.started.lock().unwrap().is_empty());
        assert_eq!(*free.lock().unwrap(), [true], "{n}: in use at the entry");
    }
}

/// The one refusal of a client that left before anything of a session existed, after `from`
/// entries, with `started` sessions started before it.
fn assert_left(f: &Fx, from: usize, started: usize) {
    assert_eq!(f.events()[from..], ["rpc.request", "session.refuse"]);
    let refused = f.sink.last("session.refuse");
    assert_eq!(refused["reason"], json!("start-failed"));
    assert_eq!(refused["cause"], json!("disconnect"));
    assert!(refused.get("id").is_none(), "{refused}");
    assert_eq!(f.fake.started.lock().unwrap().len(), started);
}

/// The client leaves while its model is hashed: the hash is stopped, the model is free again by
/// the time the refusal is recorded, and no session is started. A hash that went to its end
/// would be told from this by its time only, so the time is held to a part of a whole one.
#[tokio::test]
async fn a_client_that_leaves_during_the_hash_stops_it() {
    let f = fx("engine-left-hash");
    let m = stored(&f, &gguf_of("large", LARGE / 4));
    let whole = whole_create(&f, &m).await;
    let mut w = f.connect();
    w.send("sessions.create", create(&m, "any", "")).await;
    until_hashed(&f, &m.0).await;
    let left = std::time::Instant::now();
    w.w.shutdown().await.unwrap();
    w.ended().await;
    let left = left.elapsed();
    assert!(left < whole / 2, "ended after {left:?} of {whole:?}");
    assert_left(&f, 1, 1);
    assert!(is_free(&f, &m.0));
}

/// Clients leave while their creates wait for the library, which another call holds. None is
/// waited for; however many leave, one thread waits for the library in their place; and what it
/// asks of the library leaves no use of the model once that is free. What is counted is the
/// handles to the library: each thread that waits for it has one.
#[tokio::test]
async fn a_client_that_leaves_while_the_library_is_held_is_not_waited_for() {
    let f = fx("engine-left-lock");
    let m = stored(&f, &gguf("held"));
    let library = Arc::clone(&f.control.p.library);
    let handles = || Arc::strong_count(&library);
    let none = handles();
    let release = hold_library(&f);
    // The holder's, and one for the creates.
    let waiting = none + 2;
    for n in 0..3 {
        let mut w = f.connect();
        w.send("sessions.create", create(&m, "any", "")).await;
        eventually(|| f.events().len() == 2 * n + 1 && handles() >= waiting).await;
        // Time for one more thread, were it not for the bound. On a slow machine it may be too
        // little: this can then pass without the bound, but never fail with it.
        tokio::time::sleep(GRACE).await;
        assert_eq!(handles(), waiting, "threads after create {n}");
        w.w.shutdown().await.unwrap();
        w.ended().await;
        assert_left(&f, 2 * n, 0);
    }
    assert_eq!(handles(), waiting);
    release();
    // The one that waited has asked for the model by then, and nobody was there to take it.
    eventually(|| handles() == none).await;
    eventually(|| is_free(&f, &m.0)).await;
    // Its place is free again too.
    let r = f
        .connect()
        .call("sessions.create", create(&m, "any", ""))
        .await;
    assert_eq!(r["result"]["id"], json!("s-new"), "{r}");
}

/// A create that is dropped, as a shutdown drops it, stops its hash too, and records nothing.
#[tokio::test]
async fn a_dropped_create_stops_its_hash() {
    let f = fx("engine-dropped");
    let m = stored(&f, &gguf_of("dropped", LARGE / 4));
    let whole = whole_create(&f, &m).await;
    let mut w = f.connect();
    w.send("sessions.create", create(&m, "any", "")).await;
    until_hashed(&f, &m.0).await;
    let dropped = std::time::Instant::now();
    w.task.abort();
    assert!((&mut w.task).await.unwrap_err().is_cancelled());
    eventually(|| is_free(&f, &m.0)).await;
    let took = dropped.elapsed();
    assert!(took < whole / 2, "free after {took:?} of {whole:?}");
    assert_eq!(f.events(), ["rpc.request"; 2]);
    assert_eq!(f.fake.started.lock().unwrap().len(), 1);
}
