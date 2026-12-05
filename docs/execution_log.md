# Execution log

## 2026-12-05 - Permit configured HTTP Git mirrors

The existing outbound policy can explicitly allow HTTP for internal hosts, but
the Git subprocess restricted its transport to HTTPS. Carry the validated
HTTP permission to push, follow, and submodule operations separately from the
local-file permission. This keeps file transports disabled for an HTTP-only
allowlist. Upstream's metadata-address and DNS checks remain in force.

Verification: `go test -count=1 ./internal/gitmirror -run
'TestAllowedHTTPMirrorDoesNotEnableFileTransport|TestSubmoduleTargetAllowedHTTP'`
and `go test -count=1 ./internal/gitcompat -run TestMirrorRemoteEnv` passed.
The broader `go test ./internal/gitmirror ./internal/gitcompat ./service`
passed for the latter two packages; `TestStreamFirstParentLogStopsEarlyAndRunBatchesTags`
failed because its expected temporary push log was absent. The same test failed
on the unmodified upstream baseline with the same missing-file error.

## 2026-12-05 - Preserve exact private mirror origins

Preserve the mirror-specific scheme, host, and port allowlist as an optional
alternative to the broader shared host/CIDR outbound policy. Apply an origin's
permission only when validating and resolving that mirror URL, so it does not
extend to webhooks or other ports. Continue to reject metadata addresses, pin
the resolved address, and require explicit HTTP opt-in. Separate LFS and
submodule requests retain their existing outbound policy.

Verification: `go test ./internal/gitmirror -run
'TestPrivateMirrorOrigins|TestPrivateOriginDoesNotAllowMetadata|TestParseOriginsRejectsMalformedEntries|TestAllowedHTTPMirrorDoesNotEnableFileTransport'`
and `go test ./server -run TestConfig` passed.
