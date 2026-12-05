# Post-quantum roadmap: voynich-mcmc-annealer

**Research date:** December 4, 2026 (America/Denver). **Execution revision:** December 5, 2026. Complete the implementation and required verification below.

**Inspected source:** `release/consolidated` at `3ad870a2b6ce7c6692ef8dda6d484130c90159a9`. Publish through the existing consolidated branch after rechecking its head; preserve concurrent work and existing branch controls.

## Execution

Implement this repository through compilation, tests and its authorized runtime workflow before advancing to unrelated work. Inspect the files needed for the current change and follow immediate dependencies as they are reached. Enter another repository only to implement a dependency this change needs, then return.

Reproduce failures, repair their cause and rerun the failing operation using existing authorized resources. Keep compiler errors, native bindings, toolchain setup and provider integration in the active task until they work. A checkpoint or dependency label never substitutes for the repair.

Use the specified cryptographic profile. Resolve implementation questions in source or a focused experiment, then continue the code. Preserve the required security, recovery and performance tests. Publish through existing branch policy and preserve custody, tenant isolation, owner Stop and spending controls. Report the changed commit, actual check result and next executable action concisely.


## Threat and selection basis

[NIST's December 3 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) calls for accelerated PQ migration while retaining confidence in its standards. [CIRG's November 30 assessment](https://cirg.org/statements/1/) recommends the highest security level the application supports, mathematical diversity, and replaceable schemes. Plan for accelerated mathematical and automated cryptanalysis as a conservative threat assumption. There is no asserted break date or measured exponential attack forecast. Long-lived records and migration lead time justify starting now.

Use standardized [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), and [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) through maintained implementations; review current errata. Existing strong symmetric encryption remains useful. Native algorithm support is separate from a qualified protocol, protected key custody, and observed use.

## Actual product boundary

This is a local Python/Flask research workbench with an Electron/PyInstaller desktop shell. `voynich/launcher.py` defaults to `127.0.0.1` on an available port; its explicit `--host` option can change that boundary. `electron/main.js` launches the bundled backend, accepts the announced loopback URL, and loads it with context isolation and Node integration disabled. `voynich/webapp/app.py` exposes data-download and research-run operations. The inspected source does not establish an authenticated remote service.

`voynich/corpus.py` downloads public reference and transcription text with urllib from mutable upstream locations. `requirements.txt` and `pyproject.toml` use dependency ranges; the Electron manifest also uses version ranges. `.github/workflows/release.yml` builds installer candidates and publishes GitHub releases only on version tags. A historical README statement about absent releases is not proof of today's release state.

Start with distribution integrity and research reproducibility, and protect confidential transport where the actual path requires it. Preserve offline research, hypothesis semantics, held-out separation, and existing benchmark acceptance criteria.

## Work packages

### 1. Implement input and build provenance

Extend `voynich/corpus.py` with a versioned corpus acquisition manifest: exact upstream revision/URL, download bytes and length, SHA-256 plus additive SHA-512, normalization code/configuration, transcriber selection, license/notice identity, and derived corpus digest. Changed upstream bytes must create a new explicit dataset version; a successful HTTPS download cannot silently overwrite the identity of a prior experiment.

Pin reproducible Python/build and Electron dependency resolution through the current packaging process. Preserve the current app architecture. **Implement these artifacts:** `data/corpus-manifest.json` and `release/PQC_RELEASE.json`; these are new implementation targets. Do not vendor private datasets or credentials into the public repository.

### 2. Authenticate final installers and accepted corpus versions

Add ML-DSA-87 plus the established classical signature over the same canonical release statement, requiring both. Bind each platform installer/backend, source revision, dependency resolution, corpus manifest, notices and retained smoke-test evidence. Require an offline SLH-DSA-SHA2-256s companion at durable release/corpus-root checkpoints. Use a shared maintained verifier and independently enrolled keys, with trusted rotation and minimum-epoch policy. Keep signing secrets outside PyInstaller/build steps and candidate artifacts.

Verify before installing/running a backend or accepting an authoritative corpus version. Continue to label smoke results narrowly: loading a title does not prove solver correctness, output custody, or supported-platform installation. Preserve current Windows/macOS signing status; no certificate purchase or platform-signing change is part of this plan.

### 3. Preserve the local execution boundary

Keep the default loopback binding. Qualify host/origin checks and a per-launch authenticated local capability before claiming protection from a hostile webpage or another local client. PQ transport cannot substitute for that ordinary execution authorization. If remote access is intentionally supported later, it needs an explicit authenticated TLS 1.3 hybrid profile and a recorded deployment boundary; this roadmap does not turn `--host` into a safe public service.

Public corpus payload confidentiality is not itself a requirement, while credentials, private queries or private uploaded research would be. For any required network link, verify actual hybrid negotiation on the chosen Python/OpenSSL/client build rather than inferring it from a package version. No failed protected request may retry through an unprotected route. Upstream availability and immutable-content integrity remain separate.

### 4. Bind results and restore useful research

Extend the existing research-run/export boundary with a manifest binding input corpus version, hypothesis/model configuration, seeds, source/build, search limits, retained candidate/result bytes, held-out split and raw outcomes. Sign finalized evidence or archive checkpoints, not each annealing proposal. Preserve failed, cancelled, partial and rejected runs; a valid signature does not establish decipherment or scientific correctness.

Private user-added corpora and result archives need maintained authenticated encryption with 256-bit content keys and owner-controlled recovery. Use the local existing custody model. Recipient sharing requires a reviewed hybrid envelope with no independently decryptable classical bypass. Restore a saved experiment and reproduce its input identities, configuration and status without relabeling a failed result.

## Qualification and rollout

Measure corpus acquisition/verification, cold packaged startup, authenticated local operation, research completion, export verification and restore separately. Use LAT-D for research/signing batches with preregistered throughput, turnaround and memory limits; apply the correct native/browser session profile if a cryptographic session is added. Compare ML-DSA-87 with 65 only for an actual measured high-volume verification path. Keep the stronger durable-release/root profile.

Negative cases include changed corpus bytes at the same URL, stale normalization identity, tampered backend/installer, incorrect platform, missing mandatory signature, substituted evaluator/result/seed, replayed root and interrupted recovery. Run the existing pytest and all applicable packaged smoke paths on actual builds, then inspect the real loaded application and a completed synthetic known-answer experiment. Preserve complete benchmark semantics and held-out provenance.

KQRS 0.4.1-draft in `docs/kqrs/` supplies G-01, Q-01 where a private network path exists, Q-02–Q-07/Q-10, P-07/P-08/P-10, A-05/A-09, I-03/I-04/I-06/I-08 and V-01/V-02/V-07. This public roadmap does not expose private counterpart source or topology. No Vercel Preview, new service, live paid model call, capacity purchase or Windows signing change is required.

## Required security and implementation limits

Implement the specified cryptographic profile through the existing architecture and supported runtimes. Resolve a concrete implementation question in source or a focused experiment, then finish the affected code and tests. Preserve feature semantics, operational authority, owner Stop, approved costs and deployment controls. Maintain the required security floor, reviewed composition and independently provisioned trust.

Maintain a versioned security floor and monotonically advancing policy/key epochs in every applicable trust and recovery path. Required classical and PQ components use AND verification of the same context-bound statement; failure of either, unsupported suites, missing keys, parser errors and provider outages fail closed for the protected effect. Never fall back to a weaker algorithm or restore a revoked epoch to obtain availability. Rollback is allowed only to a demonstrably security-equivalent or stronger configuration that still satisfies the current floor. Preserve historical verification without reopening historical authority.

NEVER weaken cryptographic strength, proof relations, privacy, tenant isolation, current revocation, delegated authority, owner Stop, protected effect fences, test coverage or acceptance thresholds to gain speed, compatibility, a passing score or apparent completion. Protect issuer/root keys, canonical policy and the acceptance evaluator from candidate/agent self-modification; a candidate cannot choose its own trust root, rewrite its qualification evidence or promote itself. Complete every required boundary and its actual verification without introducing a weaker fallback.

## Preserved performance qualification

Supported browser/Flask workflows use LAT-W; native-app/service-only sessions use LAT-N. Corpus/package/research-archive custody uses LAT-D. Required corpus integrity and execution checks remain in the complete analysis operation.

For a qualifying LAT-N/LAT-W cell, preserve KQRS-LAT-001's complete-session added-overhead p95/p99 limits of 10/25 ms and 30/100 ms respectively, and cold local initialization plus first-session p95/p99 limits of 250/500 ms and 1,000/2,000 ms. Established authenticated bulk throughput must retain at least 95% of the matched baseline; each browser main-thread blocking segment attributable to the path is at most 50 ms. Measure the separately registered absolute full-path and first-use SLOs with network, queueing, proof/policy/model work and required effects enabled.

Collect at least 10,000 completed fresh/warm observations plus all failures per cell in each of three repetitions; collect at least 1,000 independent cold starts plus failed starts per cell in each of three repetitions. Use the preregistered one-sided 95% upper confidence bound for tail-overhead/cold limits and throughput loss, preserving candidate/baseline uncertainty, temporal correlation, censored observations and every error. Each repetition must pass. Candidate non-security failure rate may increase by no more than 0.1 percentage points over the matched baseline and must meet the absolute SLO; a protected-invariant failure fails regardless of speed. LAT-C/LAT-D use their registered class-specific limits and evidence plan without inheriting an interactive designation. Missing budgets or insufficient samples mean unqualified, never permission to loosen limits after seeing results.

## Source evidence inspected

- [AGENTS.md](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/AGENTS.md)
- [README.md](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/README.md)
- [pyproject.toml](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/pyproject.toml)
- [requirements.txt](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/requirements.txt)
- [voynich/__main__.py](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/voynich/__main__.py)
- [voynich/corpus.py](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/voynich/corpus.py)
- [electron/main.js](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/electron/main.js)
- [electron/package.json](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/electron/package.json)
- [.github/workflows/ci.yml](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/.github/workflows/ci.yml)
- [.github/workflows/release.yml](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/.github/workflows/release.yml)
- [docs/kqrs/adoption.json](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/docs/kqrs/adoption.json)
- [voynich/launcher.py](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/voynich/launcher.py)
- [voynich/webapp/app.py](https://github.com/seismicgear/voynich-mcmc-annealer/blob/3ad870a2b6ce7c6692ef8dda6d484130c90159a9/voynich/webapp/app.py)
