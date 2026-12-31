# Monotone delegation in seven small rules

Delegation is where most agent authorization systems quietly stop being authorization systems. Agent A has a useful capability. It spawns Agent B to work on a subtask. The easiest implementation passes the same token, the same key, or the same OAuth grant to B. At that moment the security model collapses: B can do everything A can do, and A's identity is no longer the only thing the upstream sees.

There is a better rule: a child capability must never be larger than its parent. It may be smaller. It may expire sooner. It may lose a scope. It may gain an explicit restriction. It may not gain anything.

`agentiam` implements that rule with seven checks. The checks are small on purpose. They are enforced in code before a child token is signed, and they are tested both as examples and as properties.

## The seven invariants

Let the parent token carry claims `P` and the proposed child carry `C`.

1. **Scope subset.** `C.scopes` is non-empty and every scope in it is in `P.scopes`. A child cannot add a scope it did not receive. An empty child scope set is rejected because it is useless and easy to misread.
2. **TTL ceiling.** The child's `iat` is not earlier than the parent's, its `exp` is not later than the parent's, and the child's lifetime is within the configured ceiling. The root ceiling defaults to 900 seconds, and the clock skew is bounded to five seconds.
3. **Depth ceiling.** `C.depth = P.depth + 1`, and the result must not exceed `max_delegation_depth` (default 5). This prevents an unbounded chain of sub-agents that is hard to reason about.
4. **Lineage continuity.** `C.parent_jti = P.jti`, and `C.lineage = P.lineage + [C.jti]`. The child's `jti` is fresh. A token cannot claim an ancestor it was not issued under.
5. **Owner immutability.** The human owner is copied exactly. A sub-agent does not get a new owner because the caller passed a different one in the request.
6. **Lockfile pinning.** The child keeps the parent's `mcp_lock_sha256` exactly. There is no re-attestation path that would let a child swap its tool bundle for another one while claiming continuity.
7. **Constraint narrowing.** Every parent constraint must still be present and no looser. `max_requests` can go down, never up. `repo` stays the same. Adding a supported restriction key is allowed when the parent did not set one, because that strictly narrows the child.

A pair of tokens helps make the shape concrete:

```text
root (depth 0):
  sub:      spiffe://corp.local/agent/pr-reviewer
  owner:    alice@corp.local
  scopes:   [github:pr:read, github:comment:write]
  limits:   {max_requests: 20}
  exp:      now + 300
  lineage:  [tok_root]

child (depth 1):
  sub:      spiffe://corp.local/agent/pr-reviewer-sub
  owner:    alice@corp.local
  scopes:   [github:pr:read]
  limits:   {max_requests: 5}
  exp:      now + 60
  lineage:  [tok_root, tok_child]
  parent:   tok_root
```

The child can read its assigned pull request. It cannot comment, cannot spend more than five requests, cannot outlive the parent, and cannot change its owner or lockfile. If the human revokes `tok_root`, the very next call with the child token finds the root in the lineage query and is denied.

## Why the checks are ordered the way they are

Delegation first verifies the parent. A token that is malformed, expired, or revoked cannot be used to mint anything, even if the requested child would have been smaller. After that, the service validates the requested child fields and compares them with the parent.

The order matters for a simple reason: a child-minting endpoint that trusts unverified parent input is a signing oracle. Rejecting the parent before looking at the request prevents that class of bug.

The proxy repeats the important part of the check at request time. It verifies the child's signature, claims, time window, and full lineage revocation before it looks at the requested path. The path check also enforces the `repo` constraint, so a token that is valid for a scope can still be denied for targeting the wrong repository.

## What this does not prevent

Monotone delegation limits privilege escalation. It does not stop an agent from using a privilege it was given. A child with a write scope can write. A parent with a broad scope can delegate that broad scope to a child. The design does not guess intent or inspect prompts.

It also does not make an unlimited number of agents safe. A parent can mint many children, subject to the parent's own constraints. `max_requests` is enforced with a durable quota that charges every ancestor budget in the lineage, so a child cannot quietly exceed a parent's total. Scope-level concurrency and tenant-level budgets are deployment policy, not something this schema tries to solve alone.

## How to test it

The repository has a demo that tries the obvious attacks: a child asking for a scope outside its parent, a child extending the expiry, a child changing the owner or lockfile pin, and a child continuing after the root is revoked. Each should produce a different, stable denial code.

If you are integrating the service, the useful review question is not "does the happy path work?" It is "what is the smallest capability this sub-agent needs, and can I prove the code refuses everything else?" The seven invariants are a checklist you can put in front of a reviewer, a fuzzer, or a formal model.

The code is deliberately boring here: canonical JSON, one Ed25519 signature, explicit comparisons, and a SQLite query over the lineage. Boring rules are easier to audit, and auditability is the point.
