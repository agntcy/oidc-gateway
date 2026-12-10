# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.1.7] - 2026-12-10

Adds one chart option; everything else is dependency and CI maintenance.

### Added

- **Helm**: `envoy.backend.tlsMaxVersion` renders `tls_maximum_protocol_version` on the backend cluster's TLS context. Envoy caps an upstream connection at TLS 1.2 unless this is set, so a backend that accepts exactly one version and chose TLS 1.3 refuses the handshake with `TLSV1_ALERT_PROTOCOL_VERSION`. Empty by default, leaving the rendered configuration unchanged, and only the `spiffe.enabled` path has a transport socket to parameterise (#158).

### Changed

- **Envoy**: Pin the chart's default Envoy image to `distroless-v1.40.2` rather than a floating `distroless-vX.Y-latest` tag, so the deployed image is the one that was scanned (#142).
- **CI**: Scan the chart's default Envoy image alongside the project's own, and pin Trivy to v0.76.2 (#141).
- **Deps**: Update `google.golang.org/grpc` to v1.85.0 (#157), `github.com/spiffe/go-spiffe/v2` to v2.10.0 (#156), `github.com/envoyproxy/go-control-plane/envoy` to v1.40.0 (#133), and the `google.golang.org/genproto/googleapis/rpc` digest (#128, #143, #149).
- **Deps**: The E2E test module moves to `github.com/agntcy/dir/api` v1.9.2 (#131, #137, #144, #151), and `github.com/onsi/ginkgo/v2` to v2.35.0 (#155).

### Fixed

- **Helm**: Set the chart's `appVersion` to the image it ships, so a chart installed without an explicit tag deploys the matching release (#140).

### Security

- **Deps**: Update `golang.org/x/crypto` to v0.59.0 (#134) and `golang.org/x/net` to v0.63.0 (#138).

## [v1.1.6] - 2026-11-18

Security maintenance release. No functional changes; upgrading is recommended for the toolchain and dependency fixes below.

### Security

- **Runtime**: Build with Go 1.27.4, up from 1.27.1. This fixes the 15 standard library advisories reported against the v1.1.5 image, including CVE-2026-111943 (fixed in 1.27.3) and CVE-2026-97054 (fixed in 1.27.4) (#135).
- **Image**: Refresh the `gcr.io/distroless/static:nonroot` base image digest, picking up the `ca-certificates` fix for DSA-6572-1 (#135).
- **Deps**: Update `golang.org/x/net` to v0.62.0, resolving the HTTP/2 advisories CVE-2026-78659, CVE-2026-78660, CVE-2026-78663 and CVE-2026-78669, and the `html` advisories CVE-2026-78661 and CVE-2026-97045 (#123, #132).
- **Deps**: Update `github.com/go-jose/go-jose/v4` to v4.1.7, resolving the JWK parsing DoS CVE-2026-116587 (#132).
- **Deps**: Pick up `golang.org/x/text` v0.43.0 and `golang.org/x/sys` v0.49.0 transitively.

### Changed

- **Deps**: Update `google.golang.org/grpc` to v1.84.0 (#118), `github.com/spiffe/go-spiffe/v2` to v2.9.0 (#115, #127), and the `google.golang.org/genproto/googleapis/rpc` digest (#114, #121). The E2E test module moves to `github.com/agntcy/dir/api` v1.7.1 (#112).
- **Renovate**: Group the `golang` builder image with the Go version, so a Go bump arrives as one PR that builds (#135).

### Fixed

- **CI**: Let the kind node pull the public dir images instead of side-loading them. Side-loading failed under Docker's containerd image store and had broken E2E on every run since 2026-11-02 (#135).
- **CI**: Keep the dir test environment off the public routing network and remote schema, which made `dir-apiserver` drop out of its Service endpoints and E2E fail intermittently (#119).

## [v1.1.5] - 2026-09-14

Security maintenance release. No functional changes; upgrading is recommended for the dependency fixes below.

### Security

- **Deps**: Update `google.golang.org/grpc` to v1.83.2, resolving the advisories reported against v1.82.1 (#88, #92, #102, #103).
- **Deps**: Update `golang.org/x/net` to v0.59.0 (#90) and `google.golang.org/protobuf` to v1.36.12 (#83).
- **Deps**: Pick up `golang.org/x/text` v0.42.0 and `golang.org/x/sys` v0.48.0 transitively, clearing the advisories against the earlier releases.
- **Verification**: `govulncheck` reports no known vulnerabilities in `identity`, `authzserver`, or `cmd/oidc-gateway`.

### Changed

- **Runtime**: Build with Go 1.27.1, up from 1.26.3 (#89, #96).
- **Envoy**: Update `github.com/envoyproxy/go-control-plane/envoy` to v1.39.0 (#86).
- **Deps**: Update `golang.org/x/time` to v0.16.0 (#91) and the `google.golang.org/genproto/googleapis/rpc` digest (#82).
- **Image**: Refresh the `gcr.io/distroless/static:nonroot` base image digest (#43).

### Fixed

- **CI**: Unpin the Go toolchain for the Renovate job so Go version bumps can update `go.mod` instead of deadlocking (#97).
- **CI**: Cache tool binaries and retry flaky tool downloads, so an upstream 504 no longer fails the lint, license and e2e jobs (#107).

## [v1.1.4] - 2026-08-17

### Fixed

- **Gateway**: Report the underlying OIDC token validation error instead of a generic failure (#79).

### Security

- **Deps**: Update `golang.org/x/text` to v0.39.0 (#73) and `google.golang.org/grpc` to v1.82.1 (#74).

### Changed

- **Runtime**: Build with Go 1.26.6 (#58, #60).
- **Deps**: Update `github.com/spiffe/go-spiffe/v2` to v2.8.1 (#69) and `golang.org/x/net` to v0.58.0 (#70).

## [v1.1.3] - 2026-08-06

### Added

- **Authz**: Group-based authentication, allowing authorization rules to match on group membership (#76).

## [v1.1.2] - 2026-07-21

### Added

- **Authz**: JWT-SVID validation, so SPIFFE JWT-SVIDs are verified alongside OIDC tokens (#67).
- **Gateway**: Rate limit service (#61) and local rate limiting (#57).
- **Helm**: `federatesWith` on the authz-server `ClusterSPIFFEID` for cross-trust-domain federation (#71).
- **Helm**: OpenShift install support (#48).
- **CI**: End-to-end test suite (#65) and end-to-end rate limit tests (#66); feature branch release workflow (#56).

### Changed

- **Runtime**: Build with Go 1.26.3 (#45, #46, #53).

### Security

- **Deps**: Update `golang.org/x/net` to v0.55.0 (#49) and `golang.org/x/sys` to v0.44.0 (#50).

## [v1.1.1] - 2026-05-12

### Added

- **Envoy**: Configure ALPN protocols on the Envoy listeners (#40).

### Changed

- **CI**: Replace Dependabot with Renovate for dependency automation (#29, #30, #31).
- **Deps**: Update `google.golang.org/grpc` to v1.81.0 (#38).

### Fixed

- **CI**: Correct the stale workflow configuration (#33).

## [v1.1.0] - 2026-04-30

### Added

- **Helm**: `envoy.endpoints.oidc` and `envoy.endpoints.mtls` for separate Envoy listener ports, `servicePort` mapping, and per-endpoint downstream TLS (including optional client certificate requirement on the mTLS listener).
- **Helm**: `ingress.oidc` and `ingress.mtls` so clusters can expose JWT-oriented and mTLS-oriented hostnames independently (for example TLS termination plus gRPC vs TLS passthrough).
- **Helm**: Refactor Envoy `ConfigMap` generation with a shared `oidc-gateway.envoyListener` template; the mTLS listener omits `jwt_authn` so identities come from the client certificate and ext_authz.

### Changed

- **Helm**: Service and Deployment publish only the ports for enabled endpoints; ingress templates render zero, one, or two ingresses from `ingress.oidc` / `ingress.mtls`.
- **Docs**: README and TESTING describe the two-listener / two-hostname pattern and chart migration from v1.0.0.

### Removed

- **Helm**: Legacy single top-level `ingress` configuration and the prior single-listener-oriented Envoy service port layout; operators must adopt `envoy.endpoints.*` and split ingress values.

## [v1.0.0] - 2026-04-29

### Added

- **Authz**: Support unified authorization for OIDC JWT, SPIFFE JWT-SVID, and SPIFFE X.509-SVID identities.
- **Identity**: Add lightweight `github.com/agntcy/oidc-gateway/identity` module for canonical principal parsing and formatting.
- **Gateway**: Forward a configurable canonical principal header, defaulting to `x-auth-principal`, to upstream services.
- **Helm**: Add configuration for SPIFFE downstream mTLS, principal header forwarding, and principal-based authorization rules.
- **CI**: Add Codecov configuration, coverage upload workflow, and coverage badge.

### Changed
- **Authz**: Prefer verified SPIFFE X.509-SVID identity when present, then fall back to verified bearer JWT payloads.
- **Config**: Replace user/client/workflow-specific role fields with canonical `principals` and principal-centric claim/deny-list names.
- **RBAC**: Enable wildcard matching for canonical principal assignments and enforce strict GitHub workflow wildcard semantics.
- **Docs**: Expand README and testing documentation for local development, Helm deployment, principal formats, and header trust boundaries.

### Fixed
- **Testing**: Align local Envoy integration tests with `x-jwt-payload` and configurable principal header handling.

## [v0.1.1] - 2026-04-21

### Changed
- **Release**: Prepare release v0.1.1 (#11)

### Fixed
- **Gateway**: JWKS matching (#11)

## [v0.1.0] - 2026-04-21

### Added
- **Gateway**: Migrate auth service and Helm chart from Directory (#8)
- **CI**: Go lint and unit tests, Docker build and push, Helm release to GHCR OCI, Renovate, and container security scanning (#9)

### Fixed
- **Helm**: Correct `jwt_authn` rule ordering, default image tag, and SPIRE workload class (#10)
- **Helm**: Address deep review items for reflection, TLS validation, and public paths (#10)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v1.1.4...v1.1.5)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v1.1.3...v1.1.4)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v1.1.2...v1.1.3)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v1.1.1...v1.1.2)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v1.1.0...v1.1.1)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v1.0.0...v1.1.0)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v0.1.1...v1.0.0)

---

[Full Changelog](https://github.com/agntcy/oidc-gateway/compare/v0.1.0...v0.1.1)

---

## Legend

- **Added** for new features
- **Changed** for changes in existing functionality
- **Deprecated** for soon-to-be removed features
- **Removed** for now removed features
- **Fixed** for any bug fixes
- **Security** for vulnerability fixes
