# Native component validation and source-bound CI proposal

LOCAL_PREPARATION_ONLY. No branch, pull request, workflow run, merge, deployment,
activation or trust adoption is performed by preparing this batch.

## Component scope

The candidate tests belong under validation/rfc3161/tests. They are new standalone
component tests, not replacements for existing repository tests. pytest.ini's
existing testpaths=tests and its critical/governance/dependency selection remain
unchanged. The dedicated proposed PR job builds the required native helpers and
executes every component case. No existing security test is skipped or weakened.

The existing seven unittest modules remain required. The exact twelve
Governed Export integration cases are collected from
`validation/rfc3161/tests/test_export_timestamp_review.py` and reconciled with
the JUnit result by test node name. Skips, missing, duplicate or unexpected
nodes and nonzero exit codes fail the check. The native negative cases first
require an intact positive baseline. They check the signed response, revocation
and freshness at the native verifier as well as export denial. The suite also
checks exact package binding, authority isolation and a correctly timestamped
package with an invalid export signature. Projection unit fixtures use
disposable synthetic Git repositories.

## Immutable source projection

project_source.py requires the exact candidate commit and tree. It reads a fixed
manifest from Git objects, accepts only tracked regular blobs, checks Git blob
identities and bounded sizes, and refuses aliases, path traversal, missing or
duplicate entries, existing destinations and output inside the source checkout.
It copies committed bytes, never working-tree overrides or untracked data.

The 62-file projection includes the integration implementation, exporter,
issuer and audit fixture dependencies, policy files and the existing hashed CI
lock. The workflow path filters cover the manifest inventory. The validation
working tree has a fresh local Git metadata directory containing the exact
candidate commit and root tree objects. It uses no copied Git configuration,
remotes, credentials, history or alternate object directories. The project
reverifies every projected file and disallows unexpected paths. After
validation the two designated build outputs are allowed. The source receipt
is evidence of bytes and Git identity.

## Proposed CI job

The same-repository pull request job has contents:read and no OIDC,
attestation-write or deployment permission. The existing approved checkout,
Python setup and receipt upload actions retain their refs. The acquisition
step downloads only binary wheels covered by requirements-ci.txt, with
CPython 3.11 and hash enforcement. This is the only dependency network step.
The validation step installs from that wheelhouse under the isolation gate
with --no-index, --no-deps and --require-hashes. It compares all selected
wheel digests and installed versions to the lock and requires pip check.

The proposed Linux launcher uses the hosted runner's existing sudo route
solely for a new network, PID and mount namespace, a private procfs and a
private tmpfs mask of /run. The fixed bootstrap immediately returns to the
non-root runner identity, clears supplementary groups and all capability sets
and sets no-new-privileges. There is no fallback or host configuration change.
The child receives a clean environment and checks distinct namespace IDs,
zero capabilities, the runtime socket mask, exactly lo, no external routes
and support for the exact 512 MiB verifier address-space cap before
installation, native builds or tests. The runner must permit this scoped
bootstrap through the applicable platform and owner authorization. An
unavailable primitive or insufficient authority blocks the job. The intended
isolation covers the test process and children and the direct IP network;
it is not a general filesystem sandbox for hostile code.

The Ubuntu 24.04 hosted image and native tools come from the runner. Their
actual package revisions and the OpenSSL binary digest are recorded at
execution. The Python wheel content is pinned by the existing lock. A rolling
hosted image is not an immutable native-toolchain digest.

validate_native_memory.py requires address, undefined-behavior AND leak checks.
It compiles instrumented wrapper/test helpers and runs actual public/synthetic
cases with bounded CPU, file size, descriptors, timeout and diagnostic capture.
ASan's virtual-address requirement is confined to this sanitizer job; production
verifier resource limits are unchanged. No raw sanitizer output or private keys
are exported. Receipts retain status/reason/source/binary/diagnostic hashes only.

The local environment is known to make LeakSanitizer abort under ptrace. This
script treats that as a hard failure and never retries with leak checks disabled.
The first authorized PR428 run passed all 135 original component cases and
seven required sanitizer cases on commit 5d04d4780eb36eecd12e2e954e9024cfcdfe3198.
Its broader governance lane failed six tests: two explicitly rejected ten
unapproved PEM fixtures, and four staging cases reported unclassified errors.
The repair converts only public fixture representation and test decoding;
existing runtime and public-release scanners remain byte-identical. A new head
requires its own authorized CI evidence; prior success is not inherited. Linked
OpenSSL itself is not rebuilt with instrumentation; wrapper results are scoped.

## Publication boundary

The complete source patch, file hashes, proposed PR description and validation
plan are prepared for review. Publishing a new draft PR and causing one CI round
on that exact candidate require explicit authorization. A CI round includes
normal mandatory repository checks and the new component job on the same head;
there are no automatic repair commits, retries, merge or activation in this request.

Even green CI would establish component evidence only. Native artifact adoption,
production TSA trust/clock/context, production audit/release/WORM/export integration and
execution authority remain independent gates. The operational export still denies with
EXPORT_TSA_CRYPTOGRAPHIC_VERIFIER_UNAVAILABLE. Human code review of this proposal
does not adopt the unresolved TSA trust policy.
