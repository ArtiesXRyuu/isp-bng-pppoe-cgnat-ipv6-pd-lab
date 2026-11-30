# Private clone to service health

Use an authorized disposable Ubuntu 24.04 amd64 host. The [requirements](requirements.md) describe the kernel, Docker, disk and capability gates. Smoke targets 2 CPU, 4 GiB RAM and 12 GiB free disk. Full targets 4 CPU, 8 GiB RAM and 20 GiB free disk. These targets describe the canonical lab. Scale resources require measurement.

## Checkout and inspect

Authenticate before cloning. Use GitHub CLI or an SSH key with repository read access. See [credential handling](../security/credential-handling.md).

An authorized SSH checkout can use
`git clone --branch release/v1.0.0-rc1 git@github.com:ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab.git`.

```sh
gh auth login
gh repo clone ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab -- --branch release/v1.0.0-rc1
cd isp-bng-pppoe-cgnat-ipv6-pd-lab
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
make check-release
make preflight PROFILE=smoke BGP=1 CGNAT=1
make resolve-dependencies
make bootstrap
```

The first preflight is read-only and can list expected blockers on a fresh host. Successful signed resolution writes `generated/dependency-verification.json` and `generated/versions.candidate.lock`. It authenticates the dated snapshot using the Ubuntu archive keyring and verifies exact package plans. See [bootstrap and pins](bootstrap.md). When the report is fully verified, apply the same selected snapshot.

```sh
make resolve-dependencies APPLY=1
```

An applied lock changes the source and image-build fingerprints. Review the lock diff, regenerate the manifest and validate the resulting clean revision before collecting release evidence. The source candidate uses `make release-manifest` after staging the intended inputs. If snapshot resolution fails, stop at the dependency gate and record the report. An unchanged already-verified lock can proceed.

## Prepare the host and build

Run privileged commands from the trusted checkout. The helper admits only this path to Git for that invocation under sudo. Keep `PWD` at the repository root. The root action is explicit in each mutating command.

```sh
lab_make() {
  sudo env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory \
    "GIT_CONFIG_VALUE_0=$PWD" make "$@"
}

lab_make bootstrap APPLY=1
lab_make preflight PROFILE=smoke PROBE=1 BGP=1 CGNAT=1
lab_make preflight PROFILE=full PROBE=1 BGP=1 CGNAT=1
lab_make validate-build PROFILE=full APPLY=1
```

Record the build run ID. `validate-build` invokes the scanned build including monitoring, verifies the pinned image metadata and reevaluates actual Trivy, CycloneDX and Buildx records. Inspect the sealed report. Keep build metadata in the same checkout so the deployment and release gates can recheck the current local Docker IDs.

## Activate one profile

```sh
lab_make up PROFILE=smoke APPLY=1
lab_make healthcheck PROFILE=smoke
lab_make down PROFILE=smoke INSTANCE="$INSTANCE" APPLY=1
lab_make up PROFILE=full MONITORING=1 APPLY=1
lab_make healthcheck PROFILE=full
lab_make monitoring-status PROFILE=full
lab_make down PROFILE=full INSTANCE="$INSTANCE" APPLY=1
```

Set `INSTANCE` to the latest matching `up` output before each teardown. Smoke and full share the management subnet. `up` requires empty profile state and refuses to reuse someone else’s lab. Optional monitoring errors return a failed command and preserve the healthy owned broadband deployment for diagnosis.

`make deploy PROFILE=smoke BGP=1 APPLY=1` only builds the baseline topology and access bridge state. The existing lifecycle operations that `up` calls are, in order, `configure-aaa`, `configure-cgnat`, `configure-ipv6`, `configure-bgp` and `configure-pppoe --aaa --connect-all`. Full uses `--full-fixture`. Full monitoring additionally requires the monitoring image and runs after broadband healthcheck. Use the [lifecycle guide](lifecycle.md) for diagnosis and the [validation checklist](final-validation-checklist.md) for independent owned tests and evidence.
