# Sallyport developer entry points. `make lint test` is the per-task gate (CONTRIBUTING.md).
CARGO ?= cargo --locked
MUSL  := x86_64-unknown-linux-musl

.PHONY: lint fmt clippy fuzz-check deny forbid-unsafe test test-scripts test-harness nextest nextest-rest coverage mutants mutants-wide-core mutants-wide-sallyd mutants-wide-shim mutants-wide-cli mutants-wide-keys mutants-diff mutants-diff-plan mutants-paths zizmor shim shim-check images images-gpu images-install fuzz fuzz-part fuzz-joined redteam redteam-lists redteam-names redteam-part redteam-joined engine-rows engine-rows-lint loaded-repeat redteam-gpu e2e-gpu doctor

lint: fmt clippy engine-rows-lint fuzz-check forbid-unsafe deny mutants-paths

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy -q --workspace --all-targets -- -D warnings

# tests/engine_rows.rs and tests/card_rows.rs are built with their feature only, so clippy above
# never sees them. The feature is those files' alone: were it named in src/, sallyd would have a path
# for tests.
engine-rows-lint:
	@! grep -rn 'engine-rows' crates/*/src || { echo "engine-rows-lint: the feature is named in src/"; exit 1; }
	$(CARGO) clippy -q -p sallyd --test engine_rows --test card_rows --features engine-rows -- -D warnings

# The fuzz crate is detached from the workspace, so clippy above never builds it; type-check its
# targets on the pinned stable toolchain, so a `pub` item they use cannot vanish unnoticed until
# CI's fuzz job (PROBE_NOTES "Fuzz crate on pinned stable"). This only type-checks: it neither
# builds with the sanitizer nor runs a target; CI's fuzz job stays the real build.
fuzz-check:
	$(CARGO) check -q --manifest-path fuzz/Cargo.toml --bins --target-dir target/fuzz-check

deny:
	$(CARGO) deny check
	$(CARGO) deny --manifest-path fuzz/Cargo.toml check

# SI guard (defense in depth; the workspace `forbid` lint is the real enforcement):
#  - every crate opts into workspace lints, so no crate escapes `unsafe_code = "forbid"`
#  - every crate root carries the attribute as a real line (not inside a comment)
#  - no `unsafe` token in any .rs file outside comments (tests/, src/bin/, build.rs included)
forbid-unsafe:
	@for t in crates/*/Cargo.toml; do \
	  awk '/^\[lints\]/{f=1;next} /^\[/{f=0} f&&/^workspace *= *true/{ok=1} END{exit !ok}' "$$t" \
	    || { echo "missing [lints] workspace = true: $$t"; exit 1; }; \
	done
	@for d in crates/*/; do \
	  r=$$(ls $$d/src/lib.rs $$d/src/main.rs 2>/dev/null | head -n1); \
	  [ -n "$$r" ] || { echo "no lib.rs/main.rs in $$d"; exit 1; }; \
	  grep -qE '^#!\[forbid\(unsafe_code\)\]' "$$r" || { echo "missing #![forbid(unsafe_code)]: $$r"; exit 1; }; \
	done
	@! grep -rnE '\bunsafe\b' crates --include='*.rs' | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|#!\[forbid\(unsafe_code\)\])' \
	  || { echo "unsafe keyword found"; exit 1; }

# Every command that starts containers runs through scripts/test-run.sh: a fresh run id, then
# only that run's containers and test image tags are removed; a container left after a passing
# run fails it (exit 3). Two worktrees can test at once (Task 8 PR C). An ad-hoc `cargo test`
# keeps its images cached as `localhost/sallyport-test*:local-<hash>`, never swept.
TEST_RUN := bash scripts/test-run.sh

test: test-scripts shim-check
	$(TEST_RUN) $(CARGO) test -q --workspace

# Shell-script tests (doctor's --redact filter and its look for the graphics card, the commit
# trailer check, the check that a change to an image raises its contract number or says why not, the
# mutation and coverage gates, the mutation lists' path and reach checks, the choice of a branch's
# own mutants, the nightly's shard matrix, the test-run sweep, the CI disk check, CI's install of
# cargo-nextest and cargo-fuzz, the red-team guard, the checks that CI's divided test runs lose no
# test and its divided fuzz run no target, the question whether a merge's tree was tested already,
# the loaded repeat's verdicts, the image build's Containerfile check and pins reader, its fetcher,
# its context checks and lock install, its engine build, its checks of the inference image, and the
# image job's rows), and the check that the red-team tests, the suite document and the threat model
# name each other (scripts/suite_names.py, python3 >= 3.12).
test-scripts:
	bash tests/scripts/redact_test.sh
	bash tests/scripts/card_look_test.sh
	bash tests/scripts/check_trailers_test.sh
	bash tests/scripts/image_contract_test.sh
	bash tests/scripts/mutants_gate_test.sh
	bash tests/scripts/mutants_paths_test.sh
	bash tests/scripts/mutants_reach_test.sh
	bash tests/scripts/mutants_diff_test.sh
	bash tests/scripts/nightly_shards_test.sh
	bash tests/scripts/coverage_gate_test.sh
	bash tests/scripts/test_run_test.sh
	bash tests/scripts/disk_lock_test.sh
	bash tests/scripts/disk_check_test.sh
	bash tests/scripts/install_release_test.sh
	bash tests/scripts/redteam_guard_test.sh
	bash tests/scripts/test_parts_test.sh
	bash tests/scripts/fuzz_parts_test.sh
	bash tests/scripts/tested_tree_test.sh
	bash tests/scripts/loaded_repeat_test.sh
	bash tests/scripts/image_check_test.sh
	bash tests/scripts/image_fetch_test.sh
	bash tests/scripts/image_build_test.sh
	bash tests/scripts/image_engine_test.sh
	bash tests/scripts/image_inference_test.sh
	bash tests/scripts/image_card_pins_test.sh
	bash tests/scripts/image_card_fetch_test.sh
	bash tests/scripts/image_card_engine_test.sh
	bash tests/scripts/image_card_image_test.sh
	bash tests/scripts/image_card_command_test.sh
	bash tests/scripts/image_card_options_test.sh
	bash tests/scripts/image_card_keys_test.sh
	bash tests/scripts/image_card_files_test.sh
	bash tests/scripts/image_job_rows_test.sh
	bash tests/scripts/suite_names_test.sh

# The reference harness (images/harness/harness): its tests against a fake model server and a fake
# tool server, ruff and mypy, with the wheels images/pins names. No container. Not part of
# `make test`: it needs the network once for each set of pins, and one test waits two minutes.
test-harness:
	bash scripts/test-harness.sh

# CI runner (AMENDMENTS-01 §15). nextest skips doctests, so they run separately.
nextest:
	$(TEST_RUN) $(CARGO) nextest run --workspace --no-fail-fast
	$(CARGO) test -q --workspace --doc

# What CI's `rust` job runs on a pull request: every test but the red team's, which `redteam` runs
# there. The two lists together must be the whole one (scripts/test-parts.sh).
REST_FILTER = not $(REDTEAM_FILTER)
nextest-rest:
	@mkdir -p $(REDTEAM_LISTS)
	$(LIST) >$(REDTEAM_LISTS)/whole
	$(LIST) -E '$(REST_FILTER)' >$(REDTEAM_LISTS)/rest
	$(LIST) -E '$(REDTEAM_FILTER)' >$(REDTEAM_LISTS)/run
	bash scripts/test-parts.sh split $(REDTEAM_LISTS)/whole $(REDTEAM_LISTS)/rest $(REDTEAM_LISTS)/run
	$(TEST_RUN) $(CARGO) nextest run --workspace --no-fail-fast --no-tests=fail -E '$(REST_FILTER)'
	$(CARGO) test -q --workspace --doc

# Line-coverage gates (CONTRIBUTING.md): sally-core >= 90%; sallyd egress >= 85% over the whole
# module directory, lib tests only (Task 8). rpc and llm are gated at the same
# floor (Task 7), approvals (Task 10) and tools
# (Task 11; tools/exec.rs is container-only and counts as uncovered here).
COV_MIN_CORE ?= 90
COV_MIN_EGRESS ?= 85
coverage:
	$(CARGO) llvm-cov -q -p sally-core --summary-only --fail-under-lines $(COV_MIN_CORE)
	$(CARGO) llvm-cov -q -p sallyd --lib --json --summary-only --output-path target/cov-sallyd.json
	bash scripts/coverage-gate.sh $(COV_MIN_EGRESS) target/cov-sallyd.json /crates/sallyd/src/egress/
	bash scripts/coverage-gate.sh $(COV_MIN_EGRESS) target/cov-sallyd.json /crates/sallyd/src/rpc/
	bash scripts/coverage-gate.sh $(COV_MIN_EGRESS) target/cov-sallyd.json /crates/sallyd/src/llm/
	bash scripts/coverage-gate.sh $(COV_MIN_EGRESS) target/cov-sallyd.json /crates/sallyd/src/approvals/
	bash scripts/coverage-gate.sh $(COV_MIN_EGRESS) target/cov-sallyd.json /crates/sallyd/src/tools/

# Mutation testing over the deny paths, zero survivors (AMENDMENTS-01 §15): a surviving mutant in
# a deny path is an untested control. The egress modules run in mutants-wide-sallyd below
# (Task 8), and so do approvals (maintainer's Task 10 decision 8) and tools (Task 11 decision 8;
# tools/exec.rs stays with the rt_ tests).
MUTANTS_FILES := crates/sally-core/src/manifest/validate/*.rs crates/sally-core/src/manifest/paths.rs \
                 crates/sally-core/src/manifest/links.rs crates/sally-core/src/manifest/location.rs \
                 crates/sally-core/src/manifest/host.rs crates/sally-core/src/config.rs \
                 crates/sally-core/src/manifest/mountinfo.rs crates/sally-core/src/trusted.rs \
                 crates/sally-core/src/trusted/change.rs
# The package of each list: the one name its run, its reach check and `mutants-paths` use.
MUTANTS_PACKAGE := sally-core
# $(1) package, $(2) files: cargo-mutants reaches every file of the list (scripts/mutants-reach.sh).
# Always a recipe line of its own before the run, never joined to it: the run's line hands `$$?` to
# the gate, which would read the check's status as cargo-mutants' own.
mutants_reach = bash scripts/mutants-reach.sh $(1) $(foreach f,$(2),'$(f)')
# cargo-mutants copies the tree to $$TMPDIR; /tmp is denylisted for mounts, so the copy (and the
# test fixtures under its target dir) must live elsewhere. Move the fixtures, not the wall.
# Every mutation run holds the per-user `disk-free` lock shared (scripts/disk-lock.sh): its
# copies and builds move the free space the disk-floor tests measure, so those
# tests wait for it, in either worktree. Never add --test=disk to a mutants test list. Run local
# mutation runs only through these targets, with a file override and an output directory (e.g.
# `make mutants-wide-sallyd MUTANTS_WIDE_SALLYD=<file> MUTANTS_OUT=target/<dir>` or `make mutants
# MUTANTS_FILES=<file> MUTANTS_OUT=target/<dir>`, where <file> is a path from the repository root
# such as crates/sallyd/src/oplog.rs; unset, mutants.out lands in the repo root, the nightly's
# path); never bare `cargo mutants`: it skips the disk-free lock and the TMPDIR move.
# A one-file run on a listed file with no mutant, or with only unviable ones, fails the gate by
# design (no mutant was tested); the pull request then quotes the gate's line and names the tests
# that fail when each of the file's decisions is removed by hand.
MUTANTS_TMP := $(CURDIR)/target/mutants-tmp
DISK_LOCK := bash scripts/disk-lock.sh
# Every test process a mutation run starts goes through cargo's target runner, which caps its data
# segment (RLIMIT_DATA: private writable mappings, touched or not, such as heap and thread
# stacks; PROT_NONE reservations such as malloc arenas' do not count). A mutant that allocates
# without end then fails its own test (caught) instead of exhausting the nightly runner (#82).
# 2 GiB per test process x 4 nextest test threads (.config/nextest.toml) = 8 GiB, half the
# runner's memory; change the two together. An address-space cap
# (RLIMIT_AS) does not fit: a many-core machine's tokio runtimes and malloc arenas reserve far
# more than they use.
MUTANTS_DATA_CAP := 2147483648
MUTANTS_HOST := $(shell rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
# Without the host triple the runner variable is misnamed and cargo ignores it: no cap at all.
mutants_host_check = $(if $(MUTANTS_HOST),,$(error MUTANTS_HOST is empty: `rustc -vV` gave no host, so the test memory cap would not apply))
# Tests run under nextest (.cargo/mutants.toml `test_tool`); NEXTEST_PROFILE=mutants selects the
# profile in .config/nextest.toml whose per-test limit terminates a hung test, so its mutant is
# caught in seconds instead of holding cargo-mutants' whole-mutant timeout (#82). The target
# runner applies under nextest too.
MUTANTS_ENV := TMPDIR=$(MUTANTS_TMP) NEXTEST_PROFILE=mutants \
               CARGO_TARGET_$(MUTANTS_HOST)_RUNNER='prlimit --data=$(MUTANTS_DATA_CAP) --'
# The gate fails on missed mutants; a timed-out mutant hangs a test, so it counts as detected and
# goes to the job summary (maintainer ruling, #36; scripts/mutants-gate.sh). A run in which no
# mutant was caught, missed or timed out fails too: it proves nothing. So does one in which the
# build of an unviable mutant crashed (the gate says what counts) or left no log: that mutant was
# never tested.
# MUTANTS_SHARD=k/n runs one round-robin shard, as for the wider scope below (the nightly shards
# this job too); unset, the whole set runs. MUTANTS_OUT=<dir> moves mutants.out, as below; unset,
# it stays in the root. MUTANTS_IN_DIFF=<diff file> runs only the mutants in what that diff changes:
# it is `mutants-diff`'s, below, and the nightly never sets it.
mutants:
	$(call mutants_reach,$(MUTANTS_PACKAGE),$(MUTANTS_FILES))
	$(mutants_host_check)mkdir -p $(MUTANTS_TMP)
	$(MUTANTS_ENV) $(DISK_LOCK) cargo mutants --package $(MUTANTS_PACKAGE) --no-shuffle \
	  $(if $(MUTANTS_SHARD),--shard $(MUTANTS_SHARD) --sharding round-robin) $(mutants_in_diff) \
	  $(if $(MUTANTS_OUT),--output $(MUTANTS_OUT)) $(foreach f,$(MUTANTS_FILES),--file '$(f)'); \
	  bash scripts/mutants-gate.sh $$? $(if $(MUTANTS_OUT),$(MUTANTS_OUT)/mutants.out,mutants.out)

# The wider scope (CONTRIBUTING.md "Mutation scope"): every other file whose security decisions can
# be tested without starting a container, zero survivors too. Per mutant only container-free tests
# run: the crate's unit tests plus the integration binaries that start no container (sally-core's
# all start none). Launch, teardown and the watchdog tasks stay with the rt_ tests. egress/net.rs is
# in: its unit tests are hermetic (fakes, a loopback dialer, `localhost` from
# /etc/hosts), so no mutant's run sends a packet off the machine.
# MUTANTS_SHARD=k/n runs one round-robin shard (here and in `mutants` above); MUTANTS_OUT=<dir>
# moves mutants.out.
MUTANTS_WIDE_CORE := $(addprefix crates/sally-core/src/,manifest/image.rs manifest/hostenv.rs \
                     manifest/parse.rs manifest/summary.rs manifest/types.rs manifest/units.rs \
                     manifest/diag.rs secrets/store.rs secrets/secret.rs secrets/names.rs audit/entry.rs \
                     audit/redact.rs audit/spelling.rs audit/verify.rs audit/writer.rs audit/declared.rs audit/layout.rs \
                     audit/tail.rs audit/fit.rs audit/late.rs audit/unaudited.rs \
                     fsutil.rs fd.rs text.rs paths.rs image_contract.rs \
                     recording/mod.rs recording/seal.rs recording/open.rs recording/check.rs \
                     model/mod.rs \
                     model/detect.rs \
                     model/fit.rs \
                     model/hash.rs \
                     model/gguf/mod.rs model/gguf/error.rs model/gguf/read.rs model/gguf/types.rs \
                     model/gguf/meta.rs model/gguf/tensors.rs model/gguf/keys.rs \
                     library/mod.rs library/error.rs library/dirs.rs library/index.rs \
                     library/quarantine.rs library/import.rs library/blob.rs library/name.rs \
                     library/download.rs library/templates.rs library/sweep.rs library/handoff.rs \
                     hf/mod.rs hf/error.rs hf/names.rs hf/list.rs hf/plan.rs hf/head.rs)
MUTANTS_WIDE_SALLYD := $(addprefix crates/sallyd/src/sandbox/,argv.rs audit_log.rs audit_place.rs backstop.rs check.rs types.rs profiles.rs \
                       overlap.rs scan.rs images.rs changes.rs cgroup.rs dirs.rs podman.rs binaries.rs \
                       disk.rs stage.rs ending.rs engine.rs mount_probe.rs entries.rs storage.rs hermetic.rs \
                       launch/error.rs launch/parts.rs launch/recheck.rs launch/unconfirmed.rs budget.rs orphans.rs unload.rs \
                       harness_exit.rs harness_output.rs harness_report.rs task.rs threads.rs \
                       floor.rs floor_threads.rs freezer.rs gauge.rs card.rs check_card.rs look.rs \
                       patience.rs unwaited.rs limit.rs connect.rs infer_socket.rs infer_thread.rs oci/mod.rs oci/config.rs oci/facts.rs \
                       oci/intent.rs oci/linux.rs oci/mounts.rs oci/process.rs oci/seccomp.rs) \
                       $(addprefix crates/sallyd/src/daemon/,mod.rs crash.rs startup.rs stale.rs install.rs bundled.rs \
                         library.rs unaudited.rs) \
                       crates/sallyd/src/oplog.rs \
                       $(addprefix crates/sallyd/src/recording/,mod.rs chat.rs file.rs) \
                       $(addprefix crates/sallyd/src/hf/,mod.rs error.rs conn.rs wire.rs hub.rs) \
                       $(addprefix crates/sallyd/src/session/,alone.rs cause.rs lookup.rs types.rs exit.rs secrets.rs accepted.rs \
                       rounds.rs byte_rate.rs taking.rs output.rs channel.rs run.rs) \
                       $(addprefix crates/sallyd/src/egress/,addr.rs authority.rs head.rs policy.rs server.rs \
                       hostaddrs.rs tunnel.rs net.rs ca.rs roots.rs rewrite.rs intercept.rs \
                       intercept_parts.rs intercept_tls.rs intercept_report.rs meter.rs inject.rs redact.rs \
                       local.rs hello.rs splice.rs pair.rs carry.rs thread.rs line.rs shed.rs response_head.rs) \
                       $(addprefix crates/sallyd/src/rpc/,agent.rs control.rs control_methods.rs frame.rs \
                       json.rs listen.rs mcp.rs message.rs rate.rs record.rs drive.rs attach.rs \
                       line.rs control_line.rs control_wire.rs control_models.rs \
                       control_pull.rs control_create.rs control_engine.rs chat.rs control_chat.rs \
                       control_recording.rs control_run.rs) \
                       $(addprefix crates/sallyd/src/llm/,body.rs chat.rs engine.rs engine_events.rs engine_recorded.rs engine_reply.rs \
                       engine_wire.rs head.rs host.rs io.rs reply.rs request.rs schema.rs scripted.rs server.rs) \
                       $(addprefix crates/sallyd/src/approvals/,action.rs glob.rs handler.rs hub.rs \
                       policy.rs queue.rs queue/decide.rs queue/fields.rs queue/types.rs render.rs) \
                       $(addprefix crates/sallyd/src/tools/,args.rs path.rs tag.rs fs.rs shell.rs procs.rs \
                       mod.rs dac.rs ops.rs fetch.rs fetch_url.rs fetch_client.rs pipe.rs)
MUTANTS_WIDE_SHIM := $(addprefix crates/sally-shim/src/,args.rs end.rs entry.rs output.rs relay.rs)
# The CLI's mutation scope: the clean-check, the frame client, the commands' output
# the approve loop, and the local commands (secrets, manifest/audit, doctor's decisions, the keys
# for recordings); its clap definitions and main.rs are out. Its tests start no container (a fake daemon on a Unix socket).
MUTANTS_WIDE_CLI := $(addprefix crates/sally-cli/src/,clean.rs client.rs commands.rs approve.rs \
                    secrets.rs local.rs doctor.rs usage.rs drive.rs run.rs consent.rs models.rs chat.rs marked.rs \
                    stdio.rs streams.rs pick.rs agent.rs given.rs drill.rs drill/acts.rs drill/folder.rs drill/judge.rs \
                    recording.rs recording/keys.rs recording/program.rs recording/session.rs recording/read.rs)
# The program that makes and opens the keys for recordings; its main.rs is out. tests/setup.rs, which
# also runs it behind `sally`, is left out: what it adds is the two together.
MUTANTS_WIDE_KEYS := $(addprefix crates/sally-keys/src/,keys.rs lib.rs wire.rs)
MUTANTS_WIDE_PACKAGE_CORE := sally-core
MUTANTS_WIDE_PACKAGE_SALLYD := sallyd
MUTANTS_WIDE_PACKAGE_SHIM := sally-shim
MUTANTS_WIDE_PACKAGE_CLI := sally-cli
MUTANTS_WIDE_PACKAGE_KEYS := sally-keys
MUTANTS_WIDE_TESTS_CORE :=
# Four tests of sallyd's library are left out on purpose, by name in the mutation profile
# (.config/nextest.toml): RT-NET-15's with 1024 connections, too slow on a CI runner for its slow
# period. make nextest, make redteam and CI run them.
MUTANTS_WIDE_TESTS_SALLYD := --lib --test=argv --test=scan
# The shim's relay_stall binary is left out on purpose: its tests wait out the binary's fixed 5 s
# connect and accept bounds (about 5 s to 9 s, around the mutation profile's 7.5 s slow period,
# not raised). make test and CI run it; the logic it exercises has fast library tests that run
# per mutant.
MUTANTS_WIDE_TESTS_SHIM := --lib --test=relay --test=relay_bin --test=relay_write_errors \
                           --test=relay_nothread --test=relay_panic
MUTANTS_WIDE_TESTS_CLI := --lib --test=cli --test=secrets_argv --test=harden --test=marks \
                          --test=recording
MUTANTS_WIDE_TESTS_KEYS := --lib --test=program
MUTANTS_SHARD ?=
MUTANTS_OUT ?=
MUTANTS_IN_DIFF ?=
mutants_in_diff = $(if $(MUTANTS_IN_DIFF),--in-diff '$(MUTANTS_IN_DIFF)')
# $(1) package, $(2) files, $(3) the test programs, all if empty: given to every call of cargo, so
# that a mutant's build makes those that its tests run and no other (`--cargo-test-arg` reaches the
# tests' call alone)
mutants_wide = $(mutants_host_check)mkdir -p $(MUTANTS_TMP) && $(MUTANTS_ENV) $(DISK_LOCK) cargo mutants --package $(1) \
  --no-shuffle $(if $(MUTANTS_SHARD),--shard $(MUTANTS_SHARD) --sharding round-robin) $(mutants_in_diff) \
  $(if $(MUTANTS_OUT),--output $(MUTANTS_OUT)) $(foreach f,$(2),--file '$(f)') \
  $(foreach a,$(3),--cargo-arg=$(a)); \
  bash scripts/mutants-gate.sh $$? $(if $(MUTANTS_OUT),$(MUTANTS_OUT)/mutants.out,mutants.out)
mutants-wide-core:
	$(call mutants_reach,$(MUTANTS_WIDE_PACKAGE_CORE),$(MUTANTS_WIDE_CORE))
	$(call mutants_wide,$(MUTANTS_WIDE_PACKAGE_CORE),$(MUTANTS_WIDE_CORE),$(MUTANTS_WIDE_TESTS_CORE))
mutants-wide-sallyd:
	$(call mutants_reach,$(MUTANTS_WIDE_PACKAGE_SALLYD),$(MUTANTS_WIDE_SALLYD))
	$(call mutants_wide,$(MUTANTS_WIDE_PACKAGE_SALLYD),$(MUTANTS_WIDE_SALLYD),$(MUTANTS_WIDE_TESTS_SALLYD))
mutants-wide-shim:
	$(call mutants_reach,$(MUTANTS_WIDE_PACKAGE_SHIM),$(MUTANTS_WIDE_SHIM))
	$(call mutants_wide,$(MUTANTS_WIDE_PACKAGE_SHIM),$(MUTANTS_WIDE_SHIM),$(MUTANTS_WIDE_TESTS_SHIM))
mutants-wide-cli:
	$(call mutants_reach,$(MUTANTS_WIDE_PACKAGE_CLI),$(MUTANTS_WIDE_CLI))
	$(call mutants_wide,$(MUTANTS_WIDE_PACKAGE_CLI),$(MUTANTS_WIDE_CLI),$(MUTANTS_WIDE_TESTS_CLI))
mutants-wide-keys:
	$(call mutants_reach,$(MUTANTS_WIDE_PACKAGE_KEYS),$(MUTANTS_WIDE_KEYS))
	$(call mutants_wide,$(MUTANTS_WIDE_PACKAGE_KEYS),$(MUTANTS_WIDE_KEYS),$(MUTANTS_WIDE_TESTS_KEYS))

# The run before a merge: the mutants of what this branch changes against its merge base with
# origin/main (MUTANTS_DIFF_BASE=<commit> for another), by the lists above and through the target of
# each, one run after the other and a few files of one list in each. A listed file of which only the
# tests changed runs whole; what changed and does not run is named (scripts/mutants_diff.py says which).
# `make mutants-diff-plan` prints what would run; MUTANTS_DIFF_ONLY=<file> takes one file of it. The
# output is under target/mutants-diff. The nightly runs every list whole.
MUTANTS_DIFF_BASE ?=
mutants-diff:
	python3 -I scripts/mutants_diff.py $(MUTANTS_DIFF_BASE)
mutants-diff-plan:
	@python3 -I scripts/mutants_diff.py --list $(MUTANTS_DIFF_BASE)

# Every entry of every mutation list names Rust source that exists, in the package the list's run
# mutates; a glob matches at least one file; no list is empty (scripts/mutants-paths.sh). Entries
# are quoted, so the script sees each glob as written. Every list is checked before the target
# fails.
mutants_paths = bash scripts/mutants-paths.sh $(1) $(2) $(foreach f,$(3),'$(f)') || fail=1;
mutants-paths:
	@fail=0; \
	$(call mutants_paths,MUTANTS_FILES,$(MUTANTS_PACKAGE),$(MUTANTS_FILES)) \
	$(call mutants_paths,MUTANTS_WIDE_CORE,$(MUTANTS_WIDE_PACKAGE_CORE),$(MUTANTS_WIDE_CORE)) \
	$(call mutants_paths,MUTANTS_WIDE_SALLYD,$(MUTANTS_WIDE_PACKAGE_SALLYD),$(MUTANTS_WIDE_SALLYD)) \
	$(call mutants_paths,MUTANTS_WIDE_SHIM,$(MUTANTS_WIDE_PACKAGE_SHIM),$(MUTANTS_WIDE_SHIM)) \
	$(call mutants_paths,MUTANTS_WIDE_CLI,$(MUTANTS_WIDE_PACKAGE_CLI),$(MUTANTS_WIDE_CLI)) \
	$(call mutants_paths,MUTANTS_WIDE_KEYS,$(MUTANTS_WIDE_PACKAGE_KEYS),$(MUTANTS_WIDE_KEYS)) \
	exit $$fail

# GitHub Actions static analysis.
zizmor:
	zizmor --min-severity low .github/workflows

# Fuzz smoke: 60 s per target, on x86-64 Linux (needs nightly + cargo-fuzz; CI pins both). They are those of
# fuzz/Cargo.toml, every third one in each of three parts (scripts/fuzz-parts.sh). CI runs the parts
# in three jobs, each with `fuzz-part`; `fuzz-joined`, its last job, takes what they ran (RESULT and
# RAN_1 to RAN_3 in its environment) and fails unless all succeeded and every target ran once.
FUZZ_SECS ?= 60
CARGO_FUZZ_TOOLCHAIN ?= +nightly
FUZZ_RAN := target/fuzz-ran
FUZZ_PART = FUZZ_SECS='$(FUZZ_SECS)' CARGO_FUZZ_TOOLCHAIN='$(CARGO_FUZZ_TOOLCHAIN)' bash scripts/fuzz-parts.sh run
fuzz:
	@mkdir -p target
	$(FUZZ_PART) 1 $(FUZZ_RAN)
	$(FUZZ_PART) 2 $(FUZZ_RAN)
	$(FUZZ_PART) 3 $(FUZZ_RAN)

fuzz-part:
	@mkdir -p target
	$(FUZZ_PART) $(PART) $(FUZZ_RAN)

fuzz-joined:
	@bash scripts/fuzz-parts.sh joined

# Static shim for the workspace and harness images (images/build.sh copies it into each build
# context).
shim:
	$(CARGO) build --release -p sally-shim --target $(MUSL)

# The workspace, harness and inference images (images/build.sh: fetch with the network, then build
# without it, through the build helper), and before them the engine the last one holds, compiled
# from its pinned source and compared with images/engine's snapshots. Writes
# target/images/images.lock and images.fetched; installs nothing, so a running sallyd keeps what
# it uses. A fetch or build first moves an earlier images.lock and both records (images.fetched,
# engine/record) to their .previous names, so one that fails leaves no lock; a run that stops
# before it (the shim or the helper failing to build) leaves the earlier lock.
# Nothing deletes: build contexts (one per inputs' key) and the helper's state accumulate under
# target/images; clear it by hand.
images: shim
	$(CARGO) build -q -p sallyd --example build_podman
	bash images/build.sh all

# What `images` builds and the engine image for the graphics card besides (images/card.sh), with one
# lock at the end that names all four. It downloads 1 GB more, under NVIDIA's licence, and CI does
# not run it: whoever moves the compiler's pin or the engine's runs it. An image built here is not
# to be passed on.
images-gpu: shim
	$(CARGO) build -q -p sallyd --example build_podman
	bash images/build.sh gpu

# Copies target/images/images.lock, re-checked, into sallyd's state directory (the data home's
# sallyport/, which must already exist: start sallyd once), 0600, by rename. sallyd reads it at
# its next start. Never run by `make images`. With no completed build (no images.lock) it refuses
# and leaves the installed lock as it is.
images-install:
	bash images/build.sh install

# The shim runs inside a sandbox with nothing to rely on: it must stay a static binary with no
# dependencies beyond std (it is part of what the sandbox trusts, so it stays small and dumb).
# Nor may it, or a file of an image, hold the tests' stand-in engine (an example of this crate,
# known by the file its mode is read from): an image is its pinned base, the shim, its own files
# under images/ and the pinned downloads, which images/build.sh checks one by one.
STAND_IN := /etc/stand-in-engine
shim-check: shim
	@command -v readelf >/dev/null || { echo "shim-check: readelf not found (install binutils)"; exit 1; }; \
	bin=target/$(MUSL)/release/sally-shim; \
	if readelf -d $$bin | grep -q NEEDED || readelf -l $$bin | grep -q INTERP; then \
	  echo "shim-check: $$bin is not statically linked"; exit 1; fi; \
	n=$$($(CARGO) tree -p sally-shim --prefix none -e no-dev | wc -l); \
	if [ "$$n" != 1 ]; then echo "shim-check: sally-shim has dependencies besides std"; exit 1; fi; \
	grep -qF '"$(STAND_IN)"' crates/sally-shim/examples/stand_in_engine.rs || { \
	  echo "shim-check: the stand-in engine is no longer known by $(STAND_IN)"; exit 1; }; \
	if grep -raqF '$(STAND_IN)' $$bin images; then \
	  echo "shim-check: the stand-in engine is in the shim or under images/"; exit 1; fi; \
	echo "shim-check: ok (static, std only, no stand-in engine)"

# Redacted by default: doctor output goes into reports and issues (CONTRIBUTING.md, public
# repository rules).
doctor:
	bash scripts/doctor.sh --redact

# Red-team rows implemented so far: every test named `rt_<row>_…` in the workspace (Task 6c);
# Task 13 adds the harness and the remaining M1 rows. No GPU needed. RT-AG-09 needs cgroup v2:
# without it the run fails, never skips (CONTRIBUTING.md). An empty selection fails too, and so does
# a selection whose only ignored rt_ test is not the WSL one or that does not run exactly the tests
# named in REDTEAM_NAMES (scripts/redteam-guard.sh). The filter also takes every test of a module
# named rt_ (approvals::rt_tests). A PR that adds rt_ tests runs `make redteam-names`, which writes
# that file from the tests there are (it builds them, and starts no container); a name leaves it
# only in a PR whose description has the line `Red-team test removed: <name>`, which CI checks. The
# file merges by union, so a rebase keeps both sides' names; run `make redteam-names` again after
# it, which puts them in order.
# The lists are plain text: CI sets CARGO_TERM_COLOR=always, and nextest would wrap each name in
# colour codes.
REDTEAM_FILTER := test(/(^|::)rt_/)
REDTEAM_WSL_TEST := rt_fs_11_wsl_a_windows_executable_does_not_reach_windows
REDTEAM_WSL_FILTER := test(=$(REDTEAM_WSL_TEST))
REDTEAM_NAMES := tests/redteam/test-names
REDTEAM_LISTS := target/redteam-lists
LIST = $(CARGO) nextest list --color never --workspace --message-format oneline
redteam-lists:
	@v=$$(podman info --format '{{.Host.CgroupsVersion}}'); \
	  [ "$$v" = v2 ] || { echo "redteam: cgroup v2 required (RT-AG-09), podman reports '$$v'"; exit 1; }
	@mkdir -p $(REDTEAM_LISTS)
	$(LIST) --run-ignored only -E '$(REDTEAM_FILTER)' >$(REDTEAM_LISTS)/ignored
	$(LIST) -E '$(REDTEAM_FILTER)' >$(REDTEAM_LISTS)/run
	bash scripts/redteam-guard.sh run $(REDTEAM_WSL_TEST) $(REDTEAM_NAMES) $(REDTEAM_LISTS)/ignored $(REDTEAM_LISTS)/run

redteam-names:
	@mkdir -p $(REDTEAM_LISTS)
	$(LIST) -E '$(REDTEAM_FILTER)' >$(REDTEAM_LISTS)/run
	bash scripts/redteam-guard.sh write $(REDTEAM_LISTS)/run >$(REDTEAM_LISTS)/names
	cp $(REDTEAM_LISTS)/names $(REDTEAM_NAMES)

redteam: redteam-lists
	$(TEST_RUN) $(CARGO) nextest run --workspace --no-fail-fast --no-tests=fail -E '$(REDTEAM_FILTER)'
	@# RT-FS-11's .exe part is the one approved ignored rt_ test: run on WSL, listed as skipped elsewhere.
	@if [ -e /proc/sys/fs/binfmt_misc/WSLInterop ]; then \
	  $(TEST_RUN) $(CARGO) nextest run --workspace --no-tests=fail --run-ignored only -E '$(REDTEAM_WSL_FILTER)'; \
	else echo "redteam: not WSL: $(REDTEAM_WSL_TEST) skipped (ignored), not passed"; fi

# CI's red team in three parts, PART=1 to PART=3, by nextest's own partition: the tests are dealt
# out in turn over all test files. Each part must run its own list, and says in `ran` what it ran;
# `redteam-joined`, CI's last job, takes the three (RESULT and RAN_1 to RAN_3 in its environment) and
# fails unless all parts succeeded and together ran each test of REDTEAM_NAMES once
# (scripts/test-parts.sh).
REDTEAM_REPORT := target/nextest/redteam-part/junit.xml
redteam-part: redteam-lists
	@case '$(PART)' in 1|2|3) ;; *) echo "redteam-part: PART must be 1, 2 or 3"; exit 1 ;; esac
	$(LIST) -E '$(REDTEAM_FILTER)' --partition slice:$(PART)/3 >$(REDTEAM_LISTS)/part
	rm -f $(REDTEAM_REPORT) $(REDTEAM_LISTS)/ran
	$(TEST_RUN) $(CARGO) nextest run --profile redteam-part --workspace --no-fail-fast --no-tests=fail -E '$(REDTEAM_FILTER)' --partition slice:$(PART)/3
	bash scripts/test-parts.sh ran $(REDTEAM_LISTS)/part $(REDTEAM_REPORT) >$(REDTEAM_LISTS)/ran
	@echo "redteam-part: $(REDTEAM_WSL_TEST) skipped (ignored), not passed: only make redteam runs it, on WSL"

redteam-joined:
	@bash scripts/test-parts.sh joined $(REDTEAM_NAMES)

# What the stand-in engine stands for, asked of the bundled inference image and a real model:
# MODEL is its SHA-256 in the user's library, as `sally models list` shows it. By hand only, one
# leg at a time. Without MODEL, or without an inference image and its engine's commit in the
# installed images.lock, every leg fails: none is skipped. IMAGES=<file>, an absolute path, names
# another list of the same form, read by the same rules, for images that are built and not installed.
# A test that passes prints too: the image it took, and from which list.
engine-rows:
	MODEL='$(MODEL)' IMAGES='$(IMAGES)' $(TEST_RUN) $(CARGO) nextest run -p sallyd --features engine-rows \
	  --test engine_rows -j 1 --no-fail-fast --no-tests=fail --success-output immediate

# RT-AG-09's bombs binary repeated under load (#141): LOADED_REPEATS loaded repeats of the whole
# binary (so the fork-bomb test keeps its in-process neighbours), each its own test-run, while
# `make test` runs beside them; a repeat counts only with the load alive at its start and end.
# Not busy loops: CPU load alone did not reproduce #141 (PROBE_NOTES). Results in
# target/loaded-repeat/<UTC time>/results.txt; exit 1 on any red or fewer loaded repeats than
# asked. Locally 50 with the load restarted; the nightly runs 10 on one load pass.
LOADED_REPEATS ?= 50
LOADED_REPEAT_RESTART ?= 1
LOADED_REPEAT_START_LIMIT ?= 0
LOADED_REPEAT_LIMIT ?= 600
loaded-repeat:
	@v=$$(podman info --format '{{.Host.CgroupsVersion}}'); \
	  [ "$$v" = v2 ] || { echo "loaded-repeat: cgroup v2 required (RT-AG-09), podman reports '$$v'"; exit 1; }
	LOADED_REPEAT_RESTART=$(LOADED_REPEAT_RESTART) LOADED_REPEAT_START_LIMIT=$(LOADED_REPEAT_START_LIMIT) \
	  LOADED_REPEAT_LIMIT=$(LOADED_REPEAT_LIMIT) \
	  bash scripts/loaded-repeat.sh $(LOADED_REPEATS) target/loaded-repeat/$$(date -u +%Y%m%dT%H%M%SZ)

# The red-team rows that need the graphics card (RT-GPU): tests/card_rows.rs, and tests/engine_rows.rs
# with its engine on the card. By hand only, on a WSL host with the card, one test at a time. MODEL
# and IMAGES as for engine-rows; RT-GPU-10 needs a model that takes 2,140 MiB of the card or more with
# a context of 8,192 (measured: 2,970 MiB for a file of 2.1 GiB). `make images-gpu` first, and `make
# images-install` or a list in IMAGES, which must name both engine images, since RT-GPU-02 starts the
# processor's too, and their engine_commit. Without the card, the model or the image every test
# fails: none is skipped. CI neither runs nor counts them.
redteam-gpu:
	MODEL='$(MODEL)' IMAGES='$(IMAGES)' ENGINE=card $(TEST_RUN) $(CARGO) nextest run -p sallyd --features engine-rows \
	  --test card_rows --test engine_rows -j 1 --no-fail-fast --no-tests=fail --success-output immediate

# Not built yet; it fails rather than pass vacuously.
e2e-gpu:
	@echo "$@: not implemented yet (M3)"; exit 1
