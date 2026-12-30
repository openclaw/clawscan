# Sandbox

ClawScan runs command-backed scanners and judges in
`ghcr.io/openclaw/clawscan-runtime:latest` by default:

```bash
clawscan ./my-skill --scanner skillspector
```

Use `--sandbox off` only in an already-isolated environment or for explicitly
trusted inputs with host scanner dependencies installed. It runs commands on the
host; installing dependencies does not provide isolation. Use
`--sandbox-env <NAME>` or a profile `sandbox.env` list to pass judge-specific
environment variables into the container.

## Runtime selection

Docker remains the default. On a supported Mac with Apple Container installed
and running, select it explicitly:

```bash
clawscan ./my-skill --scanner skillspector --sandbox apple
```

The same selection is available as `CLAWSCAN_SANDBOX=apple` or profile
`sandbox.mode: apple`. An explicit CLI selection takes precedence over the
environment. `--sandbox-image` selects the OCI image for either runtime; the image
must support the runtime's architecture and contain the selected scanners.

- Docker only: use the default or `--sandbox docker`.
- Apple Container only: use `--sandbox apple`; the default still requires Docker.
- Both: the explicit selection wins; there is no automatic runtime switching.
- Neither, or the selected service is stopped: command-backed scans fail before
  execution. ClawScan never silently falls back to the host or the other runtime.
- Fixture-only results without a judge or overview need neither runtime.

Apple Container uses its default container network, not Docker's `bridge` network
name. Targets and extra mounts remain read-only unless explicitly configured
writable; private working directories remain writable. Apple mount paths with
commas, equals signs, double quotes, newlines or NUL are rejected before execution rather than
assuming Docker CSV escaping works in Apple Container. Docker retains CSV support.
Credentials are forwarded by allowlisted environment variable name, not by values
in process arguments. Runtime preflight checks availability, not scanner/image
readiness; image, mount, or startup errors still fail without host fallback.

Host orchestration tools are not interchangeable with an OCI runtime CLI. Use an
orchestrator to provide a supported runtime, not as an implicit sandbox bypass.

### Runtime integration checks

After building `./clawscan`, the synthetic mount/credential test can exercise
either runtime. These tests execute only generated inert fixtures, never a real
untrusted skill. They require the chosen service and an available compatible image:

```bash
node --test scripts/docker-mounts.test.mjs
CLAWSCAN_TEST_SANDBOX=apple node --test scripts/docker-mounts.test.mjs
```

Set `CLAWSCAN_TEST_IMAGE` to use an existing image with a POSIX shell and basic
utilities. Unit tests use fake executables and are not real-runtime integration
proof.

## Worker cleanup

A supervising worker can set `CLAWSCAN_SANDBOX_RUN_ID` to a fresh random ID
(1-64 letters, digits, dots, underscores or hyphens; start with a letter or digit).
ClawScan labels each container with `org.openclaw.clawscan.run-id` and a random
`org.openclaw.clawscan.command-id`. After terminating ClawScan, the worker owns
cleanup: select containers by the exact run label, verify their ownership labels,
and remove them by container ID, including containers created after cancellation.
The selected runtime's `--rm` handles normal exits; ClawScan itself does not
sweep containers. Supervisors must use their runtime's own inspect/remove APIs.

Apple regular-file inputs are copied into private read-only staging directories;
their host parent directories are never exposed. Writable file mounts are unsupported.
