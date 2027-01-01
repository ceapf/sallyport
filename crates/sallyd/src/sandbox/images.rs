//! The pinned image must already be in local storage (MANIFEST_SPEC §3, RT-SUP-01, RT-SUP-02).
//!
//! This check exists for a clear refusal reason (`digest-mismatch`) only. The enforcement is the
//! digest reference plus `--pull=never` at `podman create`: nothing depends on the gap between
//! this check and the create. It runs through hermetic podman, after its configuration has been
//! re-checked, and fails closed on any podman error or ambiguous result.
//!
//! A bundled image must also carry this `sallyd`'s contract number in its own label
//! [`CONTRACT_LABEL`] (`image-mismatch`, RT-SUP-08): the image build writes it, so an image built
//! for another contract than this `sallyd`'s is found before anything is created. The label is
//! the word of whoever built the image: it finds a mix-up, not a forged image. An image that a
//! manifest names and `images.lock` does not needs no label, since it brings its own entry. When
//! it has one, that must be this number too: it is then most likely a bundled image that
//! `images.lock` no longer names, or one that starts from a bundled image.

use sally_core::image_contract::{self, IMAGE_CONTRACT};

use super::commands::Stored;
use super::launch::{HarnessRequest, LaunchError, Launcher, WorkspaceRequest};
use super::oci::Mismatch;
use super::oci::facts::{IMAGE_FORMAT, ImageConfig, MAX_INSPECT};
use super::types::ImageRef;
use crate::daemon::bundled::Bundled;

/// The label a bundled image carries with the contract number it was built for.
const CONTRACT_LABEL: &str = "sallyport.contract";

/// The image a launch is to use, and whether it was taken as a bundled one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chosen {
    image: ImageRef,
    bundled: bool,
}

impl Chosen {
    /// The image a manifest names.
    pub(super) fn named(image: ImageRef) -> Self {
        Self {
            image,
            bundled: false,
        }
    }

    /// The bundled image of a role.
    pub(super) fn bundled(image: ImageRef) -> Self {
        Self {
            image,
            bundled: true,
        }
    }

    /// The image.
    pub(super) fn image(&self) -> &ImageRef {
        &self.image
    }

    /// What `inspect`, podman's `RepoDigests` of the local image, says of it. `None`: `digest`,
    /// the pinned one, is not among its digests, or the output is no such list. Else whether it is
    /// a bundled one, which must have the contract label: it was taken as the bundled one, whatever
    /// the lock says, or `lock` names any of its digests. One image can have its own digest and
    /// that of the index it came from.
    fn found(&self, digest: &str, inspect: &str, lock: &Bundled) -> Option<bool> {
        let listed = digests(inspect);
        listed
            .iter()
            .any(|d| d == digest)
            .then(|| self.bundled || listed.iter().any(|d| lock.names(d)))
    }
}

/// What is wrong with an image's contract label. The image chose its text, so a malformed one is
/// never shown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContractFault {
    /// The image's config is not what `podman image inspect` prints, or too long.
    #[error("the image's config cannot be read: {0}")]
    Config(Mismatch),
    /// The image has no such label.
    #[error("the image's label {CONTRACT_LABEL} is missing")]
    Missing,
    /// The label is no contract number.
    #[error("the image's label {CONTRACT_LABEL} is not a contract number")]
    Malformed,
    /// The label names another number.
    #[error("the image's label {CONTRACT_LABEL} is {0}")]
    Other(u32),
}

impl ContractFault {
    /// What the user is to do. An image whose last stage starts from a bundled one has that one's
    /// label. The image may be anyone's and chose its number, so no text sends the user to its
    /// author's source.
    pub(super) fn remedy(&self) -> &'static str {
        match self {
            Self::Other(n) if *n > IMAGE_CONTRACT => {
                "the image is for a newer sallyd; update your own Sallyport checkout and build \
                 sallyd and sally from it, then restart sallyd, or name another image"
            }
            Self::Config(_) => {
                "build the image again, a bundled one by `make images`, then `make \
                 images-install`, then restart sallyd"
            }
            _ => {
                "run `make images`, then `make images-install`, then restart sallyd; a manifest \
                 that names this digest must name the new one, and an image made from a bundled \
                 one must be made again from the new one"
            }
        }
    }
}

/// The config of an image, once its contract label is this `sallyd`'s number exactly, or is not
/// there and the image is no `bundled` one. `config` is what `podman image inspect` printed with
/// [`IMAGE_FORMAT`].
///
/// # Errors
/// [`LaunchError::ImageMismatch`] for anything else, a config that cannot be read included.
fn contract(config: &[u8], image: &ImageRef, bundled: bool) -> Result<ImageConfig, LaunchError> {
    let fault = match ImageConfig::parse(config) {
        Err(e) => ContractFault::Config(e),
        Ok(c) => match c.labels.as_ref().and_then(|l| l.get(CONTRACT_LABEL)) {
            None if !bundled => return Ok(c),
            None => ContractFault::Missing,
            // The label is the number of `images/contract` without its newline.
            Some(text) => match image_contract::parse(format!("{text}\n").as_bytes()) {
                None => ContractFault::Malformed,
                Some(n) if n == IMAGE_CONTRACT => return Ok(c),
                Some(n) => ContractFault::Other(n),
            },
        },
    };
    Err(LaunchError::ImageMismatch {
        image: image.as_str().to_owned(),
        fault,
    })
}

impl WorkspaceRequest {
    /// The workspace image: the manifest's `runtime.image`, or the bundled default.
    ///
    /// # Errors
    /// [`LaunchError::NoDefaultImage`] when there is neither;
    /// [`LaunchError::Argv`] for a manifest image that is not a pinned reference.
    pub(super) fn image(&self) -> Result<Chosen, LaunchError> {
        match (&self.manifest.manifest().runtime.image, &self.default_image) {
            (Some(i), _) => Ok(Chosen::named(ImageRef::parse(i)?)),
            (None, Some(d)) => Ok(Chosen::bundled(d.clone())),
            (None, None) => Err(LaunchError::NoDefaultImage),
        }
    }
}

impl HarnessRequest {
    /// The harness image: the manifest's `harness.image`, or the bundled default.
    ///
    /// # Errors
    /// [`LaunchError::NoHarnessImage`] when there is neither;
    /// [`LaunchError::Argv`] for a manifest image that is not a pinned reference.
    pub(super) fn image(&self) -> Result<Chosen, LaunchError> {
        match (&self.manifest.manifest().harness, &self.default_image) {
            (Some(h), _) => Ok(Chosen::named(ImageRef::parse(&h.image)?)),
            (None, Some(d)) => Ok(Chosen::bundled(d.clone())),
            (None, None) => Err(LaunchError::NoHarnessImage),
        }
    }
}

/// An image [`Launcher::image_present`] found in local storage with its pinned digest and no
/// contract number but this `sallyd`'s; a bundled one has that number. Only that check makes one,
/// and every role's launch must hand one to the one start path, which compares it with the argv's
/// image: a launch that skips the check does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PresentImage {
    image: ImageRef,
    /// The image's own config, as the contract check read it.
    config: ImageConfig,
}

impl PresentImage {
    /// The reference.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        self.image.as_str()
    }

    /// The config that the contract check read.
    #[must_use]
    pub(crate) fn config(&self) -> &ImageConfig {
        &self.config
    }

    /// The argv runs exactly the image that was checked.
    ///
    /// # Errors
    /// [`LaunchError::Internal`] naming both when it does not (a bug).
    pub(crate) fn matches(&self, argv_image: &str) -> Result<(), LaunchError> {
        if self.as_str() == argv_image {
            Ok(())
        } else {
            Err(LaunchError::Internal(format!(
                "the checked image {} is not the argv's {argv_image}",
                self.as_str()
            )))
        }
    }
}

impl Launcher {
    /// Refuses unless hermetic podman finds the image (a digest-pinned reference) in local storage
    /// and the image it resolves to carries the pinned digest and this `sallyd`'s contract number;
    /// one that is not bundled may have no such number, but no other. Every role's launch calls it
    /// before its directories and argv are made.
    ///
    /// The name is checked by `podman image exists` alone (it resolves `name@digest` as a
    /// whole); the inspect step compares the digest only. A reference holds one `@` (the
    /// validator's pinned grammar), so `split_once` here and `rsplit_once` on podman's output
    /// agree.
    ///
    /// # Errors
    /// [`LaunchError::ImageMissing`] when the image is absent, or when `podman image inspect`
    /// does not print exactly one list of references with one carrying the pinned digest;
    /// [`LaunchError::ImageMismatch`] when the image's label is another number or malformed, or a
    /// bundled one's is missing, or the config cannot be read or is over the 64 KiB cap;
    /// [`LaunchError::Command`] when podman fails or times out, or when its output is over the
    /// 64 KiB cap (a `RepoDigests` list that long is refused whole, never cut or parsed).
    pub(super) async fn image_present(&self, chosen: &Chosen) -> Result<PresentImage, LaunchError> {
        let image = chosen.image.as_str();
        let Some((_, digest)) = image.split_once('@') else {
            return Err(missing(image, "no digest"));
        };
        if !self.exists(Stored::Image, image).await? {
            return Err(missing(
                image,
                "not in local storage (images are never pulled)",
            ));
        }
        let args = [
            "image",
            "inspect",
            "--format",
            "{{json .RepoDigests}}",
            image,
        ];
        let out = self
            .run("image inspect", args.into_iter().map(Into::into))
            .await?;
        let Some(bundled) = chosen.found(digest, &out, &self.bundled) else {
            return Err(missing(
                image,
                "the local image does not carry the pinned digest",
            ));
        };
        self.with_contract(chosen, bundled).await
    }

    /// The contract check of an image that was found; `bundled` is what [`Chosen::found`] says.
    async fn with_contract(
        &self,
        chosen: &Chosen,
        bundled: bool,
    ) -> Result<PresentImage, LaunchError> {
        let image = chosen.image.clone();
        let args = ["image", "inspect", "--format", IMAGE_FORMAT, image.as_str()];
        let out = self
            .run_raw(
                "image inspect",
                args.into_iter().map(Into::into),
                MAX_INSPECT.saturating_add(1),
            )
            .await?;
        let config = contract(&out, &image, bundled)?;
        Ok(PresentImage { image, config })
    }
}

fn missing(image: &str, why: &str) -> LaunchError {
    LaunchError::ImageMissing(format!("{image}: {why}"))
}

/// The digests in `inspect`, podman's output for one image: a single JSON list of `name@digest`
/// strings. Any other shape (several lines, not JSON, not strings) is ambiguous and has none.
fn digests(inspect: &str) -> Vec<String> {
    let refs = serde_json::from_str::<Vec<String>>(inspect.trim()).unwrap_or_default();
    refs.iter()
        .filter_map(|r| r.rsplit_once('@').map(|(_, d)| d.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::digests;

    const D: &str = "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc";

    /// Every digest of the image, whatever name stands before it; a reference without one is
    /// passed over.
    #[test]
    fn an_images_digests_are_those_of_its_repo_digests() {
        let one = format!("[\"docker.io/library/alpine@{D}\"]\n");
        assert_eq!(digests(&one), [D]);
        let other = format!("sha256:{}", "c".repeat(64));
        let two = format!("[\"docker.io/library/alpine@{other}\",\"y:1\",\"x@{D}\"]");
        assert_eq!(digests(&two), [other.as_str(), D]);
    }

    /// The start path runs only the image that was found.
    #[test]
    fn a_checked_image_matches_only_itself() {
        #![allow(clippy::unwrap_used)]
        let r = format!("ghcr.io/x/tools@{D}");
        let config = labels(&[("a", "b")]);
        let present = super::PresentImage {
            image: super::ImageRef::parse(&r).unwrap(),
            config: super::ImageConfig::parse(&config).unwrap(),
        };
        assert_eq!(present.as_str(), r);
        assert_eq!(present.config().labels.as_ref().unwrap()["a"], "b");
        present.matches(&r).unwrap();
        let other = format!("ghcr.io/x/other@{D}");
        let e = present.matches(&other).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!("internal: the checked image {r} is not the argv's {other}")
        );
    }

    /// What podman prints of an image's config with these labels.
    fn labels(of: &[(&str, &str)]) -> Vec<u8> {
        let map: std::collections::BTreeMap<_, _> = of.iter().copied().collect();
        serde_json::json!({ "Labels": map })
            .to_string()
            .into_bytes()
    }

    /// The label is checked for an image taken as the bundled one, without a lock too, and for
    /// one with any digest that the lock names in one of its four entries, whatever name and
    /// digest it was asked for by. Another digest under the lock's own name is not the lock's
    /// image.
    #[test]
    fn a_bundled_image_is_checked_and_so_is_any_the_lock_names_by_digest() {
        #![allow(clippy::unwrap_used)]
        use super::{Bundled, Chosen, ImageRef};
        let of = |name: &str, digit: char| {
            let hex = digit.to_string().repeat(64);
            ImageRef::parse(&format!("{name}@sha256:{hex}")).unwrap()
        };
        let lock = Bundled {
            workspace: Some(of("localhost/sallyport-workspace", 'a')),
            harness: Some(of("localhost/sallyport-harness", 'b')),
            inference: Some(of("localhost/sallyport-inference", 'c')),
            inference_gpu: Some(of("localhost/sallyport-inference-gpu", 'f')),
            engine_commit: None,
        };
        let none = Bundled::default();
        // What is said of `chosen` when podman lists these digests for it.
        let found = |chosen: &Chosen, digits: &str, lock: &Bundled| {
            let refs: Vec<_> = digits
                .chars()
                .map(|d| of("x/y", d).as_str().to_owned())
                .collect();
            let (_, digest) = chosen.image().as_str().split_once('@').unwrap();
            chosen.found(digest, &serde_json::to_string(&refs).unwrap(), lock)
        };
        for digit in ['a', 'b', 'c', 'f'] {
            let own = digit.to_string();
            let elsewhere = Chosen::named(of("ghcr.io/x/tools", digit));
            assert_eq!(found(&elsewhere, &own, &lock), Some(true), "{digit}");
            assert_eq!(found(&elsewhere, &own, &none), Some(false), "{digit}");
            // Asked for by its other digest, which the lock does not name.
            let index = Chosen::named(of("ghcr.io/x/tools", 'e'));
            for both in [format!("e{digit}"), format!("{digit}e")] {
                assert_eq!(found(&index, &both, &lock), Some(true), "{both}");
            }
            assert_eq!(found(&index, "e", &lock), Some(false), "{digit}");
            // The lock's image, but not the one that was asked for.
            assert_eq!(found(&index, &own, &lock), None, "{digit}");
        }
        let other = of("localhost/sallyport-workspace", 'd');
        assert_eq!(
            found(&Chosen::named(other.clone()), "d", &lock),
            Some(false)
        );
        for lock in [&lock, &none] {
            let default = Chosen::bundled(other.clone());
            assert_eq!(found(&default, "d", lock), Some(true));
            assert_eq!(found(&default, "a", lock), None);
            assert_eq!(default.image(), &other);
        }
    }

    /// Only this `sallyd`'s own number, in its one decimal form, passes. Everything else is
    /// `image-mismatch`, a config that cannot be read included; the text names the image, the
    /// fault and what to run, and never a malformed label.
    #[test]
    fn a_bundled_image_of_another_contract_is_refused_naming_the_fault() {
        #![allow(clippy::unwrap_used)]
        use super::super::launch::LaunchError;
        use super::{ContractFault, IMAGE_CONTRACT, ImageRef, MAX_INSPECT, contract};
        let image = ImageRef::parse(&format!("localhost/sallyport-workspace@{D}")).unwrap();
        let own = IMAGE_CONTRACT.to_string();
        let good = labels(&[("sallyport.contract", &own), ("other", "x")]);
        let config = contract(&good, &image, true).unwrap();
        assert_eq!(config.labels.unwrap()["other"], "x");
        let refused = |config: &[u8]| {
            let e = contract(config, &image, true).unwrap_err();
            assert_eq!(e.reason(), "image-mismatch");
            assert_eq!(e.event(), "sandbox.refuse");
            let text = e.detail();
            let LaunchError::ImageMismatch { fault, .. } = e else {
                panic!("{e:?}")
            };
            (fault, text)
        };
        let says = |what: &str| {
            format!(
                "{}: the image's label sallyport.contract is {what}, and this sallyd needs \
                 contract {own}: run `make images`, then `make images-install`, then restart \
                 sallyd; a manifest that names this digest must name the new one, and an image \
                 made from a bundled one must be made again from the new one",
                image.as_str()
            )
        };
        for n in [1, IMAGE_CONTRACT - 1] {
            let (f, text) = refused(&labels(&[("sallyport.contract", &n.to_string())]));
            assert_eq!(f, ContractFault::Other(n));
            assert_eq!(text, says(&n.to_string()));
        }
        // The image is the newer of the two: building images again would not help.
        for n in [IMAGE_CONTRACT + 1, u32::MAX] {
            let (f, text) = refused(&labels(&[("sallyport.contract", &n.to_string())]));
            assert_eq!(f, ContractFault::Other(n));
            assert_eq!(
                text,
                format!(
                    "{}: the image's label sallyport.contract is {n}, and this sallyd needs \
                     contract {own}: the image is for a newer sallyd; update your own Sallyport \
                     checkout and build sallyd and sally from it, then restart sallyd, or name \
                     another image",
                    image.as_str()
                )
            );
        }
        // Never made with this sallyd's own number; it would not be the newer one's text.
        assert!(
            ContractFault::Other(IMAGE_CONTRACT)
                .remedy()
                .starts_with("run `make images`")
        );
        for bad in [
            String::new(),
            "0".to_owned(),
            format!("0{own}"),
            format!("+{own}"),
            format!("{own}\n"),
            format!(" {own}"),
            format!("{own}.0"),
            "4294967296".to_owned(),
        ] {
            let (f, text) = refused(&labels(&[("sallyport.contract", &bad)]));
            assert_eq!(f, ContractFault::Malformed, "{bad:?}");
            assert_eq!(text, says("not a contract number"));
        }
        for none in [
            &b"{}"[..],
            br#"{"Labels":null}"#,
            br#"{"Labels":{"a":"1"}}"#,
        ] {
            let (f, text) = refused(none);
            assert_eq!(f, ContractFault::Missing);
            assert_eq!(text, says("missing"));
        }
        let mut long = good.clone();
        long.resize(MAX_INSPECT + 1, b' ');
        for bad in [&b""[..], b"[]", br#"{"Labels":{"a":1}}"#, &long] {
            let (f, text) = refused(bad);
            assert!(matches!(f, ContractFault::Config(_)), "{f:?}");
            assert!(
                text.contains("the image's config cannot be read: ")
                    && text.ends_with(&format!(
                        "needs contract {own}: build the image again, a bundled one by `make \
                         images`, then `make images-install`, then restart sallyd"
                    )),
                "{text}"
            );
        }
        long.pop();
        contract(&long, &image, true).unwrap();
    }

    /// An image that neither a role's default nor the lock names may have no contract label, and
    /// only that: one that has it is held to it, and one whose config cannot be read is refused.
    #[test]
    fn an_image_only_a_manifest_names_may_lack_the_label_but_not_have_another() {
        #![allow(clippy::unwrap_used)]
        use super::super::launch::LaunchError;
        use super::{ContractFault, IMAGE_CONTRACT, ImageRef, contract};
        let image = ImageRef::parse(&format!("ghcr.io/x/tools@{D}")).unwrap();
        for none in [
            &b"{}"[..],
            br#"{"Labels":null}"#,
            br#"{"Labels":{"a":"1"}}"#,
        ] {
            contract(none, &image, false).unwrap();
            contract(none, &image, true).expect_err("control: a bundled one needs it");
        }
        let with = |label: &str| labels(&[("sallyport.contract", label)]);
        contract(&with(&IMAGE_CONTRACT.to_string()), &image, false).unwrap();
        let fault = |config: &[u8]| match contract(config, &image, false).unwrap_err() {
            LaunchError::ImageMismatch { fault, .. } => fault,
            other => panic!("{other:?}"),
        };
        for n in [IMAGE_CONTRACT - 1, IMAGE_CONTRACT + 1] {
            assert_eq!(fault(&with(&n.to_string())), ContractFault::Other(n));
        }
        for bad in ["", "0", "x"] {
            assert_eq!(fault(&with(bad)), ContractFault::Malformed);
        }
        for bad in [&b""[..], b"[]", br#"{"Labels":{"a":1}}"#] {
            assert!(matches!(fault(bad), ContractFault::Config(_)));
        }
    }

    /// An image is found only when podman lists the pinned digest for it, in one JSON list of
    /// strings. Any other output finds nothing, for the bundled image too.
    #[test]
    fn ambiguous_or_malformed_output_does_not_match() {
        #![allow(clippy::unwrap_used)]
        use super::{Bundled, Chosen, ImageRef};
        let line = format!("[\"x@{D}\"]");
        let image = ImageRef::parse(&format!("ghcr.io/x/tools@{D}")).unwrap();
        let lock = Bundled::default();
        let of = [Chosen::named(image.clone()), Chosen::bundled(image)];
        for chosen in &of {
            assert!(chosen.found(D, &line, &lock).is_some(), "control");
        }
        for bad in [
            String::new(),
            "null".to_owned(),
            "[]".to_owned(),
            format!("{line}\n{line}"),
            format!("[{{\"r\":\"x@{D}\"}}]"),
            format!("x@{D}"),
            format!("[\"x@{D}x\"]"),
        ] {
            for chosen in &of {
                assert_eq!(chosen.found(D, &bad, &lock), None, "{bad:?}");
            }
        }
    }

    /// The manifest's `runtime.image` wins; without one the bundled default is used, and with
    /// no default either the launch is refused `no-default-image`.
    #[test]
    fn the_workspace_image_is_the_manifests_else_the_default() {
        #![allow(clippy::unwrap_used)]
        use std::sync::Arc;

        use sally_core::manifest::{HostEnv, load};

        use super::super::launch::{LaunchError, WorkspaceRequest};
        use super::super::types::{ImageRef, SessionId, SessionPaths};

        let env = HostEnv {
            home: "/nonexistent/home".into(),
            other_homes: Vec::new(),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            configured_binaries: Vec::new(),
            refused_fs_kinds: Vec::new(),
            xdg_runtime_dir: None,
            podman_storage: Vec::new(),
            env_dirs: Vec::new(),
            nproc: 8,
            mem_bytes: 16 << 30,
        };
        let header = "apiVersion: sallyport/v1\nkind: Manifest\nname: t\nmodel:\n  ref: any\n";
        let custom = format!("ghcr.io/x/tools@{D}");
        let default = format!("ghcr.io/sallyport/workspace@{D}");
        let request = |body: &str, default: Option<&str>| WorkspaceRequest {
            paths: SessionPaths::new(
                SessionId::parse("s-1").unwrap(),
                "/s".as_ref(),
                "/d".as_ref(),
            )
            .unwrap(),
            manifest: Arc::new(
                load(
                    &format!("{header}{body}"),
                    &env,
                    &std::collections::BTreeSet::new(),
                )
                .unwrap()
                .manifest,
            ),
            default_image: default.map(|d| ImageRef::parse(d).unwrap()),
            crash: crate::daemon::crash::CrashReporter::channel().0,
        };
        let from_manifest = super::Chosen::named(ImageRef::parse(&custom).unwrap());
        let from_lock = super::Chosen::bundled(ImageRef::parse(&default).unwrap());
        let named = format!("runtime:\n  image: {custom}\n");
        for d in [Some(default.as_str()), None] {
            assert_eq!(request(&named, d).image().unwrap(), from_manifest);
        }
        let bundled = request("", Some(&default)).image().unwrap();
        assert_eq!(bundled, from_lock);
        let e = request("", None).image().unwrap_err();
        assert!(matches!(e, LaunchError::NoDefaultImage), "{e}");
        assert!(e.to_string().starts_with("runtime.image: "), "{e}");
        // The harness: `harness.image`, else its bundled default.
        let harness = |body: &str, default: Option<&str>| {
            let w = request(body, None);
            super::super::launch::HarnessRequest {
                paths: w.paths,
                manifest: w.manifest,
                default_image: default.map(|d| ImageRef::parse(d).unwrap()),
                task: super::super::task::Task::parse("t").unwrap(),
                output: None,
            }
        };
        let named = format!("harness:\n  image: {custom}\n");
        for d in [Some(default.as_str()), None] {
            assert_eq!(harness(&named, d).image().unwrap(), from_manifest);
        }
        let workspace_named = format!("runtime:\n  image: {custom}\n");
        let bundled = harness(&workspace_named, Some(&default)).image().unwrap();
        assert_eq!(bundled, from_lock, "runtime.image is the workspace's");
        let e = harness(&workspace_named, None).image().unwrap_err();
        assert!(matches!(e, LaunchError::NoHarnessImage), "{e}");
    }
}
