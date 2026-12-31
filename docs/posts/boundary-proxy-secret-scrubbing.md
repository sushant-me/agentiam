# Secrets at the boundary: inject, then scrub

A zero-standing-privilege design has to answer a practical question: if the agent never sees the API key, how does the request get authenticated?

The answer is a network-boundary proxy. The agent sends a request with its workload token. The proxy verifies the token and policy, reads the real secret from a vault, injects it into the outbound request, and returns the upstream response to the agent. The secret is in the broker's memory for the length of one request. It is not written to the agent's environment.

That solves the standing-credential problem, but it creates two new questions. What stops the proxy from forwarding the secret in the wrong place? And what if the upstream echoes the secret back?

## The request path is bounded before the secret enters it

The proxy does not start with a generic HTTP forwarder and add a check. It makes the agent's target fit a small, operator-defined shape.

For each scope, `scopes.yaml` pins:

- the exact upstream origin;
- the allowed HTTP methods;
- an anchored regular expression for the path;
- the vault secret name;
- the injection header and template.

The raw request path is checked before routing. It must start with `/proxy/`, must not contain percent-encoding, fragments, backslashes, controls, duplicate separators, or dot segments, and the decoded upstream path must full-match the scope regex. That is stricter than rejecting only `%2f` or `%00`. The cost is that encoded paths are denied; the benefit is that there is no second decoder with a different idea of the target.

Headers get the same treatment. The proxy requires printable ASCII, rejects duplicate sensitive headers, strips hop-by-hop headers and any header named in `Connection`, and removes `Host`, `Authorization`, `Proxy-Authorization`, `Cookie`, `Content-Length`, `Accept-Encoding`, `Expect`, and every `X-AgentIAM-*` header before forwarding. It adds its own `Accept-Encoding: identity` so the upstream is asked for an uncompressed response.

The request body is capped and read in chunks. If the content type is JSON, the bytes are parsed strictly for validation and the original bytes are forwarded. Strict parsing rejects duplicate keys, non-finite numbers, lone surrogates, BOMs, invalid UTF-8, trailing data, and excessive nesting. The body is not interpreted as an instruction; it is only checked for shape.

## The secret is fetched late and injected once

After the token, scope, path, method, repo constraint, body, and quota checks pass, the proxy fetches the secret from the vault and applies the injection template. The template must produce printable ASCII, so a secret containing a newline or NUL cannot turn into header injection.

Before the upstream socket is opened, the proxy appends and fsyncs a signed `INJECT_ALLOW` audit event and atomically replaces the signed head checkpoint. If the audit write fails, the upstream request is never made. The audit detail includes the target and request metadata, never the secret.

The outbound request uses an HTTP client with redirects disabled and environment proxy trust disabled. A `302` from the upstream is not followed. It is denied as a scope violation, because a redirect is a request to a target the policy did not approve.

## What comes back has to be cleaned too

An upstream API is allowed to echo request data. A debug endpoint might return the `Authorization` header in JSON. A logging service might include it in an error string. A naive proxy would pass that reflection straight back to the agent, which would then hold the real secret it was never supposed to see.

The proxy decodes gzip and deflate responses and rejects anything outside that bounded set. It then builds a set of secret representations:

- the raw secret;
- URL-encoded and form-encoded forms, including both percent-hex cases;
- standard and URL-safe Base64, padded and unpadded;
- lower-case and upper-case hex.

Each representation is replaced with `[REDACTED_BY_AGENTIAM]` in the response body and in response header values. The proxy strips `Set-Cookie`, hop-by-hop headers, `Content-Encoding`, `Content-Length`, and `X-AgentIAM-*`, then sets a new length for the cleaned response. If anything was scrubbed, it appends an `INJECT_SCRUB` event before releasing the response. If the scrub audit event cannot be written, the response is withheld.

There is one subtlety worth making explicit: `x-gzip` is not the same as `gzip` to some HTTP clients. If the proxy allowed an encoding it could not decode reliably, it could return compressed bytes with the encoding header stripped. In this release, an `x-gzip` response is rejected fail-closed rather than passed through.

## What scrubbing cannot do

Scrubbing is defense in depth, not a guarantee that a secret can never leave the response. A malicious upstream can encode the secret in a way the proxy does not enumerate, split it across requests, or send it out of band entirely. Response inspection is not a substitute for choosing upstreams you trust and restricting egress.

The same is true of the audit record: it proves what the broker decided, not that the rest of the host is trustworthy. Root on the broker host, a stolen signing key, or a malicious vault defeats the boundary. The security documentation says this directly because a boundary is only useful when its limits are known.

## Why this matters for agent security

Most prompt-injection defenses try to stop the model from being fooled. That is a useful goal, but it is probabilistic and the attacker gets many attempts. A boundary proxy changes the question: if the model is fooled, what can the resulting request actually do?

With this design, the answer is bounded by a short-lived token, a scope-to-origin policy, a narrow path regex, an audit trail, and a response scrubber. None of those layers is perfect. Together they turn "the agent has the key" into "the agent has a request shape the operator agreed to", which is a much smaller thing to defend.

The implementation and tests are in the repository. The walkthrough shows a real request where the secret is injected into the upstream call and a reflected copy is scrubbed before it reaches the agent. The best way to judge the design is to run it and try to break it.
