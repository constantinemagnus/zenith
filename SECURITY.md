# Security Policy

## Supported versions

| Version | Supported |
| :--- | :--- |
| `v0.1.0-alpha` | Yes |

Zenith is a pre-1.0 alpha. Security fixes target `main`; there are no backports to older versions.

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/constantinemagnus/zenith/security/advisories/new), not in
a public issue. Include the Zenith version or commit, your OS, and steps or a bundle that reproduce the
problem.

## What Zenith protects against

Zenith limits what an app can reach through its documented interface, and detects tampering with bundles
and with cached native code. [docs/threat-model.md](docs/threat-model.md) describes the capability
profiles, the signature and trust rules, and what is out of scope.

Wasmtime isolation and `ResourceLimiter` enforce deterministic capability and memory boundaries. They are
**not** an OS kernel sandbox: `zenith-host` runs as an ordinary user process, so a 0-day in a GPU driver, in
`wgpu`/`naga`, or in the Wasmtime runtime can give an app your user's permissions.
