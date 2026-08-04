# Tyk Gateway — Zero‑Day Security Findings (first‑principles code audit)

**Scope:** remotely‑exploitable vulnerabilities reachable by an unauthenticated or low‑privilege
remote client. Discovered by static analysis of the source only (no changelog/CVE/patch diffing).
Dependency internals (`go-jose/v3`, `modelcontextprotocol/go-sdk`, Go `crypto/tls`) were fetched
and audited where a chain crossed a library boundary.

Two independent, top‑tier chains are reported first, followed by verified secondary findings.

---

## CHAIN 1 — Static mTLS client‑authentication **bypass** (attach an authorized certificate to the presented chain)

**Severity: Critical.** Attacker model: **unauthenticated** remote (for a pure static‑mTLS API the
client certificate *is* the authentication; no API key is needed).

### Root cause
`internal/crypto/helpers.go:103‑140` — `ValidateRequestCerts` iterates **every** certificate the
client presented and returns "allowed" the instant **any** of them matches the allow‑list:

```go
// internal/crypto/helpers.go:113
for _, peerCertificate := range r.TLS.PeerCertificates {   // ALL presented certs, not just the leaf
    certID := HexSHA256(peerCertificate.Raw)
    for _, cert := range certs {
        if cert == nil { continue }
        if cert.Leaf.IsCA && verifyCertAgainstCA(cert, peerCertificate) == nil {
            return nil                                       // (A) CA branch
        }
        if string(cert.Leaf.Extensions[0].Value) == certID { // (B) pinned‑SHA256 branch
            if time.Now().After(cert.Leaf.NotAfter) { return ErrCertExpired }
            return nil
        }
    }
}
```

Only `r.TLS.PeerCertificates[0]` (the **leaf**) is cryptographically bound to the client — the TLS
`CertificateVerify` message proves possession of the leaf's private key. `PeerCertificates[1:]` are
certificates the client merely *attached*; the client never proves ownership of their private keys.
`ValidateRequestCerts` nonetheless treats a match at **any** index as success.

### Why the TLS layer doesn't catch it — the `RequestClientCert` downgrade
The above is the *sole* client‑cert gate only when the TLS layer itself is **not** verifying the
chain. That is exactly what happens on a normal multi‑API gateway. `gateway/cert.go:498‑531`
(`getTLSConfigForClient`) computes per‑domain `ClientAuth`:

```go
case spec.UseMutualTLSAuth:
    if domainRequireCert[spec.Domain] == 0 {
        domainRequireCert[spec.Domain] = tls.RequireAndVerifyClientCert
    } else if domainRequireCert[spec.Domain] != tls.RequireAndVerifyClientCert {
        domainRequireCert[spec.Domain] = tls.RequestClientCert    // downgrade
    }
...
default: // any API on the same domain that does NOT use certs
    if domainRequireCert[spec.Domain] <= 0 {
        domainRequireCert[spec.Domain] = -1
    } else {
        domainRequireCert[spec.Domain] = tls.RequestClientCert    // downgrade
    }
```

As soon as a static‑mTLS API shares a domain with **any** other API — including the **default empty
domain `""`** that every API without an explicit `Domain` receives (i.e. the ordinary multi‑API
deployment) — the domain's `ClientAuth` resolves to `tls.RequestClientCert`. The transition is
order‑independent (both the mTLS‑first and non‑mTLS‑first orderings land on `RequestClientCert`).

Under `tls.RequestClientCert` Go's `crypto/tls` server **completes the handshake with an
unverified, even self‑signed, client leaf** and sets `ConnectionState.PeerCertificates` to **all**
certificates the client sent, **without chain verification** (verification runs only for
`ClientAuth >= VerifyClientCertIfGiven`). No `VerifyPeerCertificate`/`VerifyConnection` hook is
installed on this path (`gateway/proxy_muxer.go:537`; `getClientValidator` is wired only in the
`SkipClientCAAnnouncement` + `RequireAndVerify` branch at `gateway/cert.go:585‑586`). So
`CertificateCheckMW` (`gateway/mw_certificate_check.go:113`) → `ValidateRequestCerts` is the only
check, and it trusts attacker‑attached certs.

### Exploit
The attacker opens a TLS connection to the mTLS‑protected API and performs client authentication
with a two‑cert chain:

* `PeerCertificates[0] = A` — a self‑signed certificate the attacker **owns the private key for**
  (so `CertificateVerify` succeeds and the handshake completes).
* `PeerCertificates[1] = T` — an **authorized** certificate the attacker does **not** own.

Obtaining `T`:
* **Pinned‑leaf allow‑list** (`spec.ClientCertificates`): `T` is the exact DER of any authorized
  client cert — public data (sent in cleartext during any TLS ≤1.2 client‑auth handshake, returned
  by the gateway's `/tyk/certs` listing, present in CT logs if CA‑issued).
* **CA allow‑list**: `T` is **any** certificate chained to the allow‑listed CA. `verifyCertAgainstCA`
  (`helpers.go:142‑155`) sets only `Roots` and leaves `KeyUsages` at its default
  (`ExtKeyUsageServerAuth`), so even a public **server** certificate issued by that CA passes.

The gateway matches `T` at index 1 and admits the request — the attacker holds **no** authorized
private key.

### Impact
Complete bypass of the API's mutual‑TLS client authentication using only the **public** bytes of one
authorized certificate (or any cert under an allow‑listed CA). For internal/service APIs that rely
on mTLS as the primary access control this is full unauthorized access. The same routine backs the
static‑mTLS→API‑key binding, so it also undermines the identity of those sessions.

### Not affected / disproof
* A single static‑mTLS API on a **dedicated** domain stays `RequireAndVerifyClientCert`; there the
  self‑signed leaf `A` fails chain verification and the handshake is rejected. The vuln is specific
  to the shared/empty‑domain deployment (the multi‑API norm for a gateway).
* The **Control API** mTLS path is **not** vulnerable: it early‑returns `RequireAndVerifyClientCert`
  with the ControlAPI `ClientCAs` and installs the leaf validator (`gateway/cert.go:470‑476`).

### Proof of concept (runnable, passing)
`internal/crypto/zz_bypass_poc_test.go` (`go test ./internal/crypto/ -run
TestStaticMTLSChainBypass_PoC`) stands up a real `crypto/tls` server with
`ClientAuth: tls.RequestClientCert`, builds the allow‑list entry exactly as
`certs/manager.go:343,376‑378` does (`certID = HexSHA256(DER)` cached in
`Leaf.Extensions[0].Value`), and calls the real `crypto.ValidateRequestCerts`:

```
attack   [A,T] (attacker owns only A's key, allowlist=[T]) -> 200 ADMITTED   (peer certs=2; leaf A matches=false; attached T matches=true; leaf-only check would REJECT=true)
control  [A]   alone                                        -> 403 REJECTED
control  [T]@idx0 signed with A's key                       -> TLS handshake FAILS ("tls: invalid signature by the client certificate")
--- PASS: TestStaticMTLSChainBypass_PoC
```

The third control proves the attacker cannot authenticate *as* `T` directly (TLS
`CertificateVerify` binds only index 0), so the multi‑cert loop is the sole reason `[A,T]` is
admitted. **Go stdlib evidence:** `crypto/tls/handshake_server.go` `processCertsFromClient` skips the
chain‑verification block unless `ClientAuth >= VerifyClientCertIfGiven` (`>=3`; `RequestClientCert==1`)
and sets `c.peerCertificates = certs` (all presented certs) regardless; `CertificateVerify` is checked
only against `peerCertificates[0]`.

---

## CHAIN 2 — MCP access‑control (TBAC) & rate‑limit **bypass** via `Content‑Type` case differential

**Severity: High.** Attacker model: authenticated **low‑privilege** MCP consumer (holds a valid key
whose policy denies certain tools/resources/prompts). Fully **self‑contained** for the REST‑as‑MCP
adapter (no external server required); the generic MCP‑proxy variant additionally needs an
RFC‑compliant upstream, which is the norm.

### Root cause — a parser differential between the security gate and the execution engine
The gateway recognizes a request as JSON‑RPC/MCP only via a **case‑sensitive** prefix check, and
**fails open** when it does not match:

```go
// gateway/mw_jsonrpc.go:74‑82
func (m *JSONRPCMiddleware) validateJSONRPCRequest(r *http.Request) bool {
    if r.Method != http.MethodPost { return false }
    contentType := r.Header.Get(headerContentType)
    return strings.HasPrefix(contentType, contentTypeJSON) // contentTypeJSON == "application/json", byte‑exact
}
// gateway/mw_jsonrpc.go:182‑184
if !m.validateJSONRPCRequest(r) {
    return nil, http.StatusOK   // no JSONRPCRoutingState is ever created; request passes through
}
```

HTTP media types are case‑**insensitive** (RFC 9110 §8.3.1), but this check is byte‑exact. A request
with `Content-Type: Application/json` (capital `A`) is not recognized → **no routing state** → every
downstream MCP gate no‑ops because each bails on `state == nil` / empty primitive type:

* `gateway/mw_jsonrpc_access_control.go:42‑45` — JSON‑RPC **method** ACL: `if state == nil { return … }`
* `gateway/mw_mcp_access_control.go:43` — per‑tool/resource/prompt **TBAC**:
  `if state == nil || state.PrimitiveType == "" { return … }`
* `gateway/res_handler_mcp_list_filter.go:45‑48` — `tools/list` **response filtering**: `if state == nil { return }`

The request is then proxied verbatim to the MCP execution engine. Authentication still runs (the
attacker uses their valid key); only the MCP **authorization** layer is skipped.

### The execution engine accepts the case‑variant — chain closes
For the **REST‑as‑MCP synthetic adapter** the engine is Tyk's own bundled
`modelcontextprotocol/go-sdk v1.6.0`, and it validates `Content-Type` **case‑insensitively**:

```go
// go-sdk mcp/streamable.go:270
if req.Method == http.MethodPost && baseMediaType(req.Header.Get("Content-Type")) != "application/json" { … 415 }
// go-sdk mcp/streamable.go:562
func baseMediaType(value string) string { mediaType, _, err := mime.ParseMediaType(value); … return mediaType }
```

`mime.ParseMediaType` lower‑cases the media type, so `Application/json` → `application/json` and the
SDK **executes** the request. The attacker sets `Accept: application/json, text/event-stream`
(`streamableAccepts`, `streamable.go:542`, requires both for POST — attacker‑controlled). The
synthetic‑adapter dispatch runs regardless of the skipped policy:

```
// gateway/mw_jsonrpc_rest_as_mcp_policy.go:70   parseSyntheticAdapterJSONRPC — same case‑sensitive HasPrefix → returns (nil,false)
// gateway/mw_jsonrpc_rest_as_mcp_policy.go:42‑44 prepareRESTAsMCPPolicy      → returns (nil policyCtx, responded=false)
// => deniesRESTAsMCPMethod (:160), deniesRESTAsMCPPrimitive TBAC (:172), enforceRESTAsMCPEndpointRateLimits (:191) are ALL skipped
// gateway/mw_jsonrpc.go:338                       processSyntheticMCPAdapterRequest → SDKAdapter.StreamableHTTPHandler(...).ServeHTTP(w, r)  // executes
```

So the gate (case‑sensitive) and the engine (case‑insensitive) disagree on one byte, and the ACL is
skipped while the tool still runs. For a **generic MCP proxy**, the unrouted request is forwarded to
`Spec.Proxy.TargetURL` (`gateway/reverse_proxy.go:288‑314`); any RFC‑compliant upstream (including
one built on this same SDK) accepts `Application/json` and executes.

### Exploit
```
POST /<mcp-listen-path>/ HTTP/1.1
Authorization: <attacker's valid low‑privilege key>
Content-Type: Application/json                       <-- capital A is the whole exploit
Accept: application/json, text/event-stream

{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"<denied_tool>","arguments":{}}}
```
The same request with lowercase `application/json` is correctly blocked (403 JSON‑RPC "not
available"). `resources/read` (blocked URIs) and `prompts/get` behave identically, and
`{"method":"tools/list"}` returns the **unfiltered** catalogue.

### Impact
A low‑privilege consumer bypasses per‑key/per‑policy Tool‑Based Access Control (and, on the
REST‑as‑MCP adapter, per‑endpoint **rate limits**): it invokes tools/resources/prompts it was
explicitly denied and enumerates the full catalogue — the exact guarantee the feature exists to
provide.

### Variant (no upstream leniency required)
`primitiveTypeForMethod` (`gateway/mw_jsonrpc.go:154‑165`) maps **only** the exact strings
`tools/call`, `resources/read`, `prompts/get`; anything else yields `PrimitiveType == ""`, which
`mw_mcp_access_control.go:43` treats as "skip". Spec‑compliant methods that reference a
resource/prompt but are **not** in that map — e.g. `resources/subscribe`, `completion/complete` — are
never subjected to the per‑resource block‑list, so a client denied `secret://…` can
`{"method":"resources/subscribe","params":{"uri":"secret://db/credentials"}}` against a compliant
server. (`tools/call ` with a trailing space is the same class against a normalizing upstream.)

---

## Secondary findings (verified, config‑dependent)

### S1 — OAuth2 token‑exchange / scope‑check authorizes on **unverified** JWT claims
`gateway/mw_oauth2.go:132` parses the inbound bearer with
`internal/oauth2common/claims.go:28` `ParseUnverifiedClaims` (`jwt.WithoutClaimsValidation()` +
`ParseUnverified`; `alg=none`/tampered accepted) and then decides scope authorization
(`mw_oauth2.go:96`) and drives RFC 8693 token exchange (provider selection from the forged `iss`,
`ee/middleware/oauth2tokenexchange/exchange.go:36`). The exchange **cache key** is built purely from
unverified `iss`+`sub`+config (`internal/oauth2common/cache_key.go:27‑42`) and a cache **hit returns
a previously‑exchanged token with no caller re‑verification**
(`ee/middleware/oauth2tokenexchange/cache.go:30‑32`), so a forged token with a victim's `iss`+`sub`
replays the victim's live upstream token (`azp`/actor are absent from the key).

`OAuth2Middleware` always reads the raw `Authorization` header and never binds it to the
authenticated session, so this is reachable whenever the request's real credential is **not** the
`Authorization` bearer — i.e. **dynamic mTLS** (`AuthKey` `UseCertificate` mode authenticates by cert
hash and does not require a valid bearer, `gateway/mw_auth_key.go:137‑192`) or an API key relocated
to a custom header/cookie. Paired with JWT‑on‑`Authorization` it is safe; the default AuthKey‑on‑
`Authorization` fails closed. **Config‑dependent** (auth method that leaves `Authorization` free +
oauth2 scheme), architecturally unsound. Defense gap: `OAuth2Middleware.EnabledForSpec` should also
assert `!UseKeylessAccess`, and the scheme should verify the token or bind it to the session.

### S2 — Custom‑policy mass‑assignment trusts an attacker‑suppliable `org_id`
`internal/policy/apply.go:104‑109`: when a session carries `MetaData["policies"]`, those embedded
policy objects **replace** the trusted policy store (`internal/policy/store.go:52‑57` returns the
supplied policy as‑is). The only integrity check is `apply.go:133`
`if policy.OrgID != *t.orgID { skip }` — validating attacker data against attacker data. Setting the
embedded `org_id` to the target org (public, low‑entropy) yields `quota_max:-1`, unlimited `rate`,
and arbitrary `access_rights`. A complete escalation **primitive**, but a dedicated trace of every
data‑plane `session.MetaData` writer found **no** remote path that lands the required
`[]interface{}` under `meta_data.policies`: JWT/OIDC/OAuth writers use fixed keys and overwrite
metadata; plugin/coprocess writers are string‑typed (the `.([]interface{})` assertion fails) or are
author‑controlled; and `/tyk/keys` is admin‑secret‑gated. So this is a **latent** primitive, not
remotely reachable by default. Two hardening concerns remain: an OAuth client's free‑form
`meta_data` is treated as a trusted policy source via `TagsFromMetadata` (`mw_jwt.go:1164`) for any
JWT that names that client, and a virtual‑endpoint `SessionMeta` (`map[string]interface{}`) can
carry a `policies` array unchecked into the session. Fix: never derive the trust boundary (`OrgID`)
from the same untrusted object, and reserve/strip the `policies` metadata key.

### S3 — SSRF via URL‑rewrite escape gap
`gateway/mw_url_rewrite.go:358` skips `url.QueryEscape` for any context value beginning with `http`
(`if escape && !strings.HasPrefix(valStr, "http")`), so an attacker header/query/cookie value like
`http://169.254.169.254/…` is spliced raw into the rewrite target; `shouldRewriteHost` sets
`RetainHost` and the director sends the outbound request to the attacker host
(`gateway/reverse_proxy.go:277‑318`, proven by the existing `TestReverseProxyRetainHost`). Requires
an operator rewrite that places a request‑derived context var at the URL host (documented feature,
non‑default).

### S4 — GraphQL: client headers re‑expanded for secret labels
`gateway/reverse_proxy.go:1098‑1105` runs `ReplaceTykVariables` over **every** outbound header value
(cloned wholesale from the client) for GraphQL APIs, so `X-Anything: $secret_env.PROD_SECRET` (or
`$secret_vault.…`, `$secret_file.…`) is expanded into the upstream request. Injection bar is only
`GraphQL.Enabled`; exfiltration requires the attacker to observe the upstream‑bound request (or a
chain with S3's host rewrite).

### S5 — Unbounded request‑body buffering → memory‑exhaustion DoS (pre‑auth)
`config.MaxRequestBodySize` has no default (unlimited); `gateway/proxy_muxer.go:52,78` caps only when
`> 0`. Pre‑auth `io.ReadAll` sinks (`gateway/mw_jsonrpc.go:91`, `gateway/coprocess.go:109`,
`gateway/mw_basic_auth.go:129`) buffer whole bodies, so large/concurrent uploads OOM‑kill the
process. Default‑config weakness.

### S6 — HMAC / HTTP‑signature auth: non‑constant‑time compare + replay
On APIs using HMAC/HTTP‑signature auth (`EnableSignatureChecking`):
* `gateway/mw_http_signature_validation.go:171` compares the computed signature with the
  attacker‑supplied one via `==` (byte‑wise, short‑circuiting) — a timing side‑channel enabling
  byte‑by‑byte signature recovery (same class at `signature_validator/validate.go:37,45` using
  `bytes.Equal`). Fix: `subtle.ConstantTimeCompare`.
* `gateway/mw_http_signature_validation.go:277‑279` — `checkClockSkew` returns *accept* whenever
  `HmacAllowedClockSkew <= 0`, which is the **default**, so signatures have an unbounded replay
  window; and `(request-target)` is not a mandatory signed component (`:416‑418`), so a signature
  covering only `date` is valid for any method/path/body with that Date. Enables capture‑replay and
  cross‑endpoint signature reuse.

Both are Medium (timing needs many samples vs. network jitter; replay needs one captured signature).

### S7 — Upstream certificate‑**pinning** bypass (same class as Chain 1, outbound/MITM side)
`gateway/cert.go:161‑194` `verifyPeerCertificatePinnedCheck` enables pinning by setting
`tlsConfig.InsecureSkipVerify = true` (line 167) — disabling normal chain verification — and then
admits the connection if **any** certificate in the presented chain matches a pinned key:

```go
tlsConfig.InsecureSkipVerify = true            // cert.go:167 — normal verification OFF
...
for _, rawCert := range rawCerts {             // whole chain presented by the upstream
    fingerprint := crypto.HexSHA256(pub)
    for _, w := range whitelist { if w == fingerprint { return nil } }  // match on ANY ⇒ pass
}
```

Only `rawCerts[0]` (the leaf) is bound to the TLS session. A man‑in‑the‑middle (or a malicious
upstream) presents `[attacker‑leaf (session uses its key), <pinned‑cert‑appended>]`: the session is
encrypted to the **attacker's** key while the pin check passes on the appended cert. `validatePublicKeys`
(`cert.go:197‑225`, used by `customDialTLSCheck`) has the identical any‑match loop. Because
`InsecureSkipVerify` removes leaf↔pin linkage, the certificate‑pinning control (whose entire purpose
is to stop MITM of the gateway→upstream connection) is defeated. Medium (MITM threat model). Fix:
pin against `rawCerts[0]` only, or verify chain linkage. *(Inbound counterpart is Chain 1;
`ValidateRequestCerts`'s only other caller — the Control API mTLS at `server.go:831` — is not
exploitable because that path forces `RequireAndVerifyClientCert`, so the TLS layer verifies the
leaf before the helper runs.)*

---

## Cleared during the audit (documented to avoid re‑work)
* MCP **loop‑auth bypass** (`mw_mcp_loop_auth.go`): trust is an internal Go context value set only on
  a gateway‑built upstream request (`mcp_pairing.go:395`), re‑validated against the pairing index —
  **not** forgeable from a client header. Path args are `PathEscape`d.
* JWT **signature verification is sound** (dedicated pass complete): `assertSigningMethod`
  (`mw_jwt.go:1694`) pins the token's actual method to the configured one (RS/HS confusion,
  `alg=none` blocked); JWKS paths return typed key *objects* from admin‑controlled URLs (no
  attacker `jwk`/`jku`/`x5u` trust); `go-jose/v3` `JSONWebKeySet.Key(kid)` does exact `KeyID==kid`
  matching; the IdP registry uses `kid`/`iss` only to *select* among admin‑registered keys and still
  verifies the signature. The only residual JWT issue is the config‑gated, self‑limiting fail‑open
  when `JWTSigningMethod` is unset with an inline public‑key `JWTSource` (`mw_jwt.go:1711‑1741`) — a
  non‑functional config for legitimate RSA clients, so unlikely to be deployed.
* Request path is otherwise defensively coded (comma‑ok type assertions, bounds‑checked `Split`
  indexing, RE2 regex — no ReDoS, `encoding/json` MaxDepth) — no deterministic single‑request panic
  found.
* Control API `/tyk/*` is secret‑gated (`checkIsAPIOwner`) + optional mTLS; admin mass‑assignment
  surfaces are not reachable without the shared secret.
* A recurrence sweep for the three exploitable classes confirmed the codebase *otherwise* uses the
  correct patterns — `getClientValidator` (`cert.go:331`), `setCommonNameVerifyPeerCertificate`
  (`reverse_proxy.go:851`) and every `mw_auth_key.go` cert path verify `PeerCertificates[0]` (the
  proven leaf); JWT `aud` "any‑match" is correct because the token is signed; `Bearer` scheme
  parsing is case‑insensitive in the *safe* direction; `AuthORWrapper` and OAS request validation
  fail **closed**. This makes `ValidateRequestCerts`/pinning (Chain 1, S7) and the case‑sensitive
  JSON‑RPC gate (Chain 2) the genuine anomalies. (One minor pre‑existing extra: endpoint
  blacklist‑by‑**method** at `api_definition.go:2146` compares `r.Method` case‑sensitively — backend‑
  dependent, low severity.)

---

## Methodology
Findings were produced by a diverse portfolio of parallel analysis agents grouped by attack‑surface
family (crypto auth, OAuth2/token‑exchange, MCP/JSON‑RPC, privilege escalation, injection/SSRF,
crash/DoS, mTLS), with adversarial verifier agents re‑checking every concrete bug and dependency
boundaries (`go-jose`, `go-sdk`, Go `crypto/tls`) audited directly. Chains 1 and 2 each survived
independent corroboration.
