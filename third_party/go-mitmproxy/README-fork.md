# Local go-mitmproxy fork

This directory is a vendored fork of `github.com/lqqyt2423/go-mitmproxy` v1.9.2,
wired through the `replace` directive in the root `go.mod`.

Changes are limited to the per-dial hooks required by ARTEX's outbound policy:
the proxy must ask the caller before connecting to a target and must not resolve a
name again after the policy check. Keep the fork minimal so upstream updates stay
reviewable.

The directory keeps the upstream `go.mod`; the root module replaces the
upstream package with this local copy. Build and tests of ARTEX run from the
root module.
