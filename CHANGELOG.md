# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.1] - 2026-12-29

### Dependencies

- Bumped the [nxe-json](https://github.com/kjdev/nxe-json) submodule from 0.5.0 to 0.6.0
- Bumped the [nxe-phase](https://github.com/kjdev/nxe-phase) submodule from 0.1.0 to 0.2.0

## [0.6.0] - 2026-09-02

### Dependencies

- Add the `nxe-phase` submodule and register the PREACCESS/ACCESS phase handlers through `nxe_phase_add_handler()` (priority `NXE_PHASE_PRIO_OAUTH2_TOKEN` = 250) instead of a direct `ngx_array_push()`. nginx's `ngx_http_init_phase_handlers()` walks each phase's handler array tail-to-head, so the previous direct push made this module's execution order relative to other same-phase modules (e.g. auth-jwt, auth-apikey) depend on `--add-module` / `load_module` order rather than on `nginx.conf`. With `nxe-phase`, the order is fixed by the shared priority band regardless of build/load order.

## [0.5.0] - 2026-07-13

### Added

- Add the `auth_oauth2_token_phase` directive
  - Mirrors `auth_jwt_phase` from nginx-auth-jwt: lets `preaccess | access` select the module's execution phase (default `access`, compatible with existing behavior)
  - Lets a PREACCESS-fixed module such as `ngx_http_limit_req_module` key on a claim variable resolved by this module (e.g. `$oauth2_token_sub`)
  - With `preaccess`, this module returns `NGX_DECLINED` (not `NGX_OK`) on successful authentication and hands off to the remaining PREACCESS-phase handlers (e.g. `limit_req`/`limit_conn`), so the claim variable is available regardless of `load_module` order. Note that nginx core's `auth_delay` is only wired into the ACCESS phase and does not apply in `preaccess`; see `docs/DIRECTIVES.md` for details

## [0.4.1] - 2026-06-03

### Changed

- Bump the `nxe-json` submodule from 0.2.0 to 0.5.0
  - Backward-compatible additions only; no existing `nxe_json_*` call sites required changes (build and full test suite pass unchanged)
  - 0.3.0: object iteration API (`nxe_json_object_size`, `nxe_json_object_iter*`)
  - 0.4.0: `nxe_json_stringify_compact_sorted`, a key-sorted variant of the compact serializer for canonical output
  - 0.4.1: `nxe_json_stringify_*` output is now NUL-terminated (`data[len] == '\0'`); `len` semantics are preserved, so length-based consumers are unaffected
  - 0.5.0: scalar constructors and deep copy (`nxe_json_deep_copy`, `nxe_json_from_integer`, `nxe_json_from_boolean`, `nxe_json_null`)

## [0.4.0] - 2026-05-22

### Added

- Add the `auth_oauth2_token_www_authenticate` directive
  - Mirrors `auth_jwt_www_authenticate` from nginx-auth-jwt: `on` (default) keeps the existing `Bearer error="invalid_token"` challenge, `off` suppresses the module-emitted header entirely, and a string value substitutes the challenge with arbitrary text (supports `$variable` expansion)
  - Lets MCP Resource Server deployments return a standalone `WWW-Authenticate: Bearer resource_metadata="..."` challenge ([MCP Authorization 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/authorization) + [RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728)); previously the module-emitted value and an `error_page`-driven `add_header` were coalesced into one physical header, causing some clients to drop `resource_metadata`

## [0.3.0] - 2026-05-21

### Added

- Add the `auth_oauth2_token_claim_set` directive
  - Binds an arbitrary JSON field from the Introspection response to a nginx variable
  - Strings are emitted verbatim, arrays are comma-joined, and other types (numbers, booleans, null, objects) are rendered as their compact JSON representation
  - Useful for claims not covered by built-in variables, e.g. audience binding on MCP Resource Servers ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707))
  - The parsed JSON is retained for the request lifetime via pool cleanup, so cache-hit paths also reconstruct the variable
- Add the `auth_oauth2_token_require` directive
  - Mirrors `auth_jwt_require`: in the ACCESS phase, evaluates one or more variables after Introspection completes with `active: true`, and rejects the request if any variable is empty or `"0"`
  - Optional `error=code` selects the rejection status code (default `401`); the value must be `400-599`, excluding `444` / `499`
  - Multiple variables on a single directive and multiple directives in the same scope are AND-combined
  - Enables the MCP Resource Server pattern (`map`-based `aud` / `scope` checks returning 401 / 403) without the broken `if`-based workaround that runs in the REWRITE phase before introspection populates the variables

### Fixed

- Skip `auth_oauth2_token_require` when introspection is disabled
  - In exchange-only mode (`introspect=off, exchange=on`) the require block ran with no introspection result, so `auth_oauth2_token_claim_set`-derived variables were empty and even valid tokens were rejected with 401/403
  - Guard the require evaluation with `lcf->introspect` so it only runs after a successful Introspection (`active: true`), matching the documented contract
- Scope `auth_oauth2_token_require` `error=` per directive
  - The error code was previously stored as a single location-wide value, so multiple directives in the same scope overwrote each other and a default-401 directive could return 403 because a later directive specified `error=403`
  - Each directive now carries its own error code, so multiple directives can reject with independent statuses (e.g. audience mismatch → 401, missing scope → 403)

## [0.2.0] - 2026-05-18

### Added

- Add the `nxe-json` submodule (v0.1.0, `https://github.com/kjdev/nxe-json`)
  - `git submodule update --init` is required before building

### Changed

- Replace in-tree JSON handling with the `nxe_json_*` API
  - Remove the bundled `src/ngx_auth_oauth2_token_json.{c,h}`
- Bump the `nxe-json` submodule to 0.2.0
  - Add `nxe_json_object_get_integer` / `nxe_json_object_get_boolean` helpers
  - Zero-clear extractor out-params on failure as a defensive safeguard
- Replace 2-step typed-field extraction on IdP responses with `nxe_json_object_get_integer` / `nxe_json_object_get_boolean`
  - Introspection response `active` / `exp`
  - Token Exchange response `expires_in`
  - Drops the intermediate `nxe_json_t *` locals and shortens each call site to a single condition

### Security

- Parse IdP responses with `nxe_json_parse_untrusted()`
  - Apply structural limits (depth / array size / string length / object key count) to network-sourced JSON
  - Harden against structural DoS from a malicious or compromised IdP
- Cap the IdP response size at 64 KiB with a module-defined constant
  - Use the module-defined `NGX_AUTH_OAUTH2_TOKEN_HTTP_RESPONSE_MAX_SIZE` (64 KiB) instead of `nxe-json`'s `NXE_JSON_MAX_SIZE` (1 MiB)
  - RFC 7662 / RFC 8693 responses are typically a few KiB, so a larger cap would leave an unnecessarily large memory amplification surface
  - Short-circuit during chain traversal in `ngx_auth_oauth2_token_http_response_body()` so oversize responses are rejected before allocating and copying into a request-pool buffer
  - Drop the `nxe_json.h` include from `http.c`, which was only kept for the size constant

## [0.1.0] - 2026-04-02

### Added

- Token Introspection (RFC 7662): Validate Bearer Token via IdP introspection endpoint
  - Request body construction and response parsing (active, sub, scope, client_id, exp)
  - Subrequest callback with raw response preservation for caching
- Token Exchange (RFC 8693): Exchange for scope-constrained token and forward to downstream services
  - Request body construction (grant_type, subject_token, subject_token_type, audience, scope)
  - Response parsing (access_token, token_type, expires_in)
  - Authorization header replacement with exchanged token
- Shared memory cache using `ngx_slab_pool_t`
  - Red-black tree (`ngx_str_rbtree`) for O(log n) lookups
  - TTL-based expiration with automatic purge
  - Independent zones for introspection and exchange
- IdP communication via `ngx_http_subrequest()` with client credentials (Basic auth)
- 10 directives (`auth_oauth2_token_*`) for client auth, introspection, exchange, and cache configuration
- 7 nginx variables: `$oauth2_token_active`, `$oauth2_token_sub`, `$oauth2_token_scope`, etc.
- 3 operation modes: introspect only / exchange only / introspect + exchange
