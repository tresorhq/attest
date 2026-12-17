# Releasing `attest`

> Operator runbook for cutting a new SDK release across all language ports.
>
> Audience: Tresor maintainers. Customers do not need to read this.

The repo holds three independent SDKs that ship to three different
package ecosystems:

| Subdir        | Distribution                             | Tag prefix      |
| ------------- | ---------------------------------------- | --------------- |
| `go/`         | `github.com/tresorhq/attest/go`          | `go/v*`         |
| `python/`     | PyPI `tresorhq-attest` (import `attest`) | `python/v*`     |
| `typescript/` | npm `@tresorhq/attest`                   | `typescript/v*` |

Each subdir is versioned independently. A "release" usually means
re-cutting a single language; a coordinated multi-language release
is just three tag pushes.

---

## When to release

You only need to cut an SDK release for one of these:

1. **Trust-chain change.** The pinned `release-root.pub` rotated (see
   [`docs/release-root-ceremony.md`][ceremony] in `tresor-platform`). All
   active SDKs MUST be re-released so customers can pin the new key
   before the old bundle expires.
2. **Behaviour change.** A bug fix or a tightening of the verifier.
3. **Spec extension.** New optional fields in the envelope or bundle.

Cosmetic doc-only changes do **not** require a release.

---

## Pre-release checklist (any language)

1. `main` is green on CI (`go-ci`, `python-ci`, `typescript-ci`).
2. The release-root pubkey in `<lang>/.../release-root.pub` matches the
   one in `tresor-platform/apps/trust-ui/release-root.pub` (single
   source of truth).
3. At least one signed bundle exists at
   `https://trust.tresor.co/api/<workload>.json` whose JWS verifies
   under the new pubkey. If not, **publish the bundle first** — an SDK
   that pins a key with no live bundle = customers fail closed.
4. Bumped version is greater than the last published one (PyPI / npm
   pages are the source of truth).

---

## Versioning policy

- **Pre-1.0 (alpha / beta).** Bump the third segment for any change
  (`0.1.0a1` → `0.1.0a2`, `0.1.0-alpha.1` → `0.1.0-alpha.2`).
- **1.0+.** SemVer.
  - Patch: bug fixes that don't change verifier behaviour.
  - Minor: new optional knobs; pinned key rotation (clients must
    upgrade to talk to bundles signed by the new key — that's a
    customer-facing trust-chain change).
  - Major: breaking API change, or removal of an old release-root key
    from the SDK.
- The three languages do **not** have to share a version. The Go module
  may be at `v0.3.0` while Python is `0.4.0a2`; that's fine.

---

## Python (`python/v*`)

PyPI publish is via [Trusted Publishing][trusted] (OIDC, no API token in
the repo).

```bash
# 1. Bump the version.
$EDITOR python/pyproject.toml          # bump [project].version

# 2. Build + smoke-test locally.
cd python
rm -rf dist build *.egg-info
python -m build
twine check dist/*
pip install dist/tresorhq_attest-0.X.Y-py3-none-any.whl
python -c "from attest import AttestedTransport; print('ok')"

# 3. Commit, tag, push.
cd ..
git add python/pyproject.toml
git commit -m "release: python tresorhq-attest 0.X.Y"
git tag python/v0.X.Y
git push origin main python/v0.X.Y
```

The `python-publish.yml` workflow watches `python/v*` tags. It runs the
build inside `python/`, validates with `twine check`, then publishes to
PyPI via OIDC. Confirm the release on
<https://pypi.org/project/tresorhq-attest/>.

> **First-time setup.** PyPI Trusted Publishing must be configured once
> on the PyPI project page: Add Trusted Publisher → GitHub →
> `tresorhq/attest`, workflow `python-publish.yml`, environment `pypi`.

---

## TypeScript (`typescript/v*`)

npm publishing is via [Trusted Publishing][npm-trusted] (OIDC, no API token
in the repo) and is **staged**: the workflow uploads the tarball to the npm
staging area, and a maintainer approves it with 2FA before it goes live.
GitHub OIDC is also what signs the [npm provenance][provenance] statement.

```bash
# 1. Bump the version.
$EDITOR typescript/package.json        # bump "version"

# 2. Refresh lockfile + smoke-test locally.
cd typescript
npm install                            # updates package-lock.json
npm test
npm run build
npm pack --dry-run                     # sanity-check what ships

# 3. Commit, tag, push.
cd ..
git add typescript/package.json typescript/package-lock.json
git commit -m "release: @tresorhq/attest 0.X.Y"
git tag typescript/v0.X.Y
git push origin main typescript/v0.X.Y
```

The `typescript-publish.yml` workflow watches `typescript/v*` tags. It
runs `npm ci`, `npm test`, `npm run build`, then `npm stage publish
--access public --provenance`, which places the version in the npm
staging area without publishing it.

```bash
# 4. Approve the staged version (2FA prompt).
cd typescript
npm stage list @tresorhq/attest     # find the stage-id for 0.X.Y
npm stage view <stage-id>           # review what was staged
npm stage approve <stage-id>        # publishes it
```

You can approve (or reject) the same staged version in the **Staged
Packages** tab on npmjs.com instead. Confirm the release on
<https://www.npmjs.com/package/@tresorhq/attest> (the **Provenance**
badge should appear and link back to the workflow run).

> **First-time setup.** All of this is on the npm side; the repo needs no
> secret. Package settings → **Trusted Publisher** → GitHub Actions:
>
> - Organization: `tresorhq`
> - Repository: `attest`
> - Workflow filename: `typescript-publish.yml`
> - Environment name: `npm`
> - Leave the optional "allowed actions" additions (direct `npm publish`,
>   `npm dist-tag`) **unchecked** so only staged publishes are accepted
>   from CI.
>
> The GitHub environment `npm` still exists, but holds no secrets (only
> used for the `environment.url` link). The old `NPM_TOKEN` repo secret
> can be deleted. Both trusted and staged publishing need npm >= 11.15
> and Node >= 22.14, which the workflow installs.

---

## Go (`go/v*`)

Go has no central registry; tagging is the publish step. The proxy
(`proxy.golang.org`) picks up the tag on the next `go get`.

```bash
# 1. Pre-flight.
cd go
go mod tidy
go vet ./...
go test -count=1 ./...

# 2. Bump `version` in go/cmd/tresor-verify/main.go to match the tag; it is
#    what `tresor-verify version` prints. Then tag + push.
cd ..
git tag go/v0.X.Y
git push origin go/v0.X.Y

# 3. Prime the proxy (optional but courteous).
GOPROXY=proxy.golang.org go list -m github.com/tresorhq/attest/go@v0.X.Y
```

Verify on <https://pkg.go.dev/github.com/tresorhq/attest/go>.

> **Important: the local-dev `replace` in `tresor-zero/go.mod` must be
> removed** before downstream consumers can resolve the published
> module. After tagging, open a follow-up PR in `tresor-zero` that:
>
> 1. Bumps `github.com/tresorhq/attest/go` to `v0.X.Y` in `go.mod`
> 2. Removes the `replace github.com/tresorhq/attest/go => ../attest/go`
>    directive
> 3. Runs `go mod tidy` to populate `go.sum`

---

## Two-tier signing (release-root + workload-manifest delegate)

Since the 2026-05 spec extension (§10), trust bundles MAY carry a
`delegated_keys.workload_manifest` Ed25519 key. When present, SDKs verify
the in-image workload-identity manifest JWS under that delegate; when
absent, SDKs fall back to the release-root key.

Operationally this means:

- The **release root** (YubiKey) signs the bundle only. It never touches
  CI again after the bundle is published.
- The **workload-manifest key** is provisioned to CI as a PEM secret
  (`WORKLOAD_MANIFEST_SIGNING_KEY_PEM_{TEST,PROD}` in `tresor-platform`)
  and is used by image-build workflows to sign the in-image JWS.

Releases that materially change the verifier's handling of
`delegated_keys` (or the schema thereof) should:

1. Ship a `v1.delegated/` conformance fixture covering the change (see
   `conformance/cmd/gen-v1 -delegated`).
2. Bump all three SDKs in lockstep — a verifier that ignores the field
   would silently lose the chain-of-trust property.
3. Note the change in `RELEASING.md` history if the schema grew.

Rotating just the workload-manifest key does **not** require an SDK
release: the new key ships in the next signed bundle and SDKs read it
from there. Only release-root rotation requires re-pinning in SDKs.

---

## Coordinated trust-root rotation

When the release-root key rotates, all three SDKs need a release in
quick succession. Recommended order:

1. **Sign + publish a new trust bundle** with the new key (so a freshly
   upgraded SDK has something to verify against). Keep the old bundle
   reachable too if the spec allows it (it does in v1: clients fall
   back once on bundle-fetch retry).
2. **Cut all three SDK releases on the same day.**
   - PyPI and npm propagate fast (≤5 min).
   - Go module proxy may take longer; pre-warm it via `go list`.
3. **Announce on the status page** with: new kid, list of new package
   versions, link to the bundle.
4. **Wait one bundle lifetime** (default 30 days) before destroying
   the old release-root key entry in the secret manager — gives
   late-upgrading customers a forensics trail if something goes sideways.

---

## Troubleshooting

**PyPI publish fails with "OIDC token mismatch".**
The trusted-publisher config on PyPI doesn't match the workflow file
name, env name, or repo. Re-check: project must specify `tresorhq/attest`,
workflow `python-publish.yml`, environment `pypi`.

**npm stage publish fails with 403 / E404 / ENEEDAUTH.**
The npm trusted publisher doesn't match the workflow. Re-check the
package's **Trusted Publisher** settings: organization `tresorhq`,
repository `attest`, workflow filename `typescript-publish.yml`
(filename only, with the `.yml` extension), environment `npm`. Also
confirm the job still has `permissions: id-token: write` and runs on a
GitHub-hosted runner (self-hosted runners are not supported by trusted
publishing).

**`go list` returns 410.**
Tag isn't pushed, or the tag prefix doesn't match `go/v*`. Confirm
`git push origin go/v0.X.Y` actually went through (`git ls-remote
--tags origin | grep go/`).

**Verifier rejects a freshly-published bundle.**
Most likely the SDK was tagged before the bundle was signed with the
new release-root key, and the cached build pinned the old `release-root.pub`.
Bump and re-tag (PyPI and npm don't allow re-publishing the same
version).

[ceremony]: https://github.com/tresorhq/platform/blob/main/docs/release-root-ceremony.md
[trusted]: https://docs.pypi.org/trusted-publishers/
[npm-trusted]: https://docs.npmjs.com/trusted-publishers
[provenance]: https://docs.npmjs.com/generating-provenance-statements
