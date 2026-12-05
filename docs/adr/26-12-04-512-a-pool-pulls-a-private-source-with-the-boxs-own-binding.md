# 26-12-04-512 — A pool pulls a private source with the box's own binding

- **Status**: Proposed (would amend
  [26-10-23-948](26-10-23-948-a-pool-pulls-a-cached-source-first-and-a-client-supplies-what-the-pull-could-not.md)
  §§3–4: a pull refused for want of a credential is retried with a binding the
  box already holds before the source is recorded `needs_credential`)
- **Date**: 2026-12-04
- **Relates to**:
  - [26-10-23-948](26-10-23-948-a-pool-pulls-a-cached-source-first-and-a-client-supplies-what-the-pull-could-not.md),
    the anonymous pull and the lent credential this sits between.
  - [26-11-04-253](26-11-04-253-git-credential-delivery-is-an-explicit-client-policy.md),
    the client's `ask`/`lend`/`local` policy, unchanged here.
  - [26-10-27-880](26-10-27-880-access-to-a-secret-is-a-binding-held-to-static-routes-and-no-judge-decides-it.md)
    §§4–6, bindings, static routes and the pool's HTTP audit.
  - [26-10-30-584](26-10-30-584-a-credential-policy-file-supplies-a-bindings-routes.md),
    the policy file a binding's routes come from.
  - [26-10-10-545](26-10-10-545-git-reaches-a-pool-only-from-a-client-and-is-cached-there-per-remote.md)
    §§5–7, the per-remote cache, its namespaces and the box's remotes.
  - [0031](0031-agent-credentials-are-a-portable-protocol-with-ephemeral-sentinels.md),
    sentinels and the resolver.
  - 26-12-01-109
    (proposed), whose `github-app` secrets this would serve as it serves any
    token.
  - [26-11-24-142](26-11-24-142-a-push-refreshes-a-remote-sources-pool-copy-of-its-remote.md)
    (proposed), a later refresh of the same cache.

## Context

Checked against `main` at `d67c897`.

A box has two git paths to its remote, and they are authorized differently.

**Pushing and fetching from inside the box** go to the real remote: `origin`
is the source's remote (545 §6), and git reaches it through the pool proxy,
which swaps a binding's sentinel for the secret only on the routes the binding
allows (0031, 880 §4). A policy can allow one repository's
`info/refs`/`git-upload-pack` (read) or its `.git/**` (read and push). This is
where an identity is spent: the forge records the push, the branch and the PR
as the secret's account. A team running one forge account (or GitHub App) per
agent role gets per-role attribution and per-role reach from bindings alone,
and nothing about it depends on where the box was created from.

**The pool's pull, which fills the cache the box is cloned from**, is anonymous
(948 §1; `gitcache.Store.Pull`, `pool-agent/gitcache/pull.go`). A private
remote answers with an auth challenge, the source is recorded
`needs_credential` (948 §3), and a client must answer: by lending its user's
`git credential fill` result for one request, or by fetching on its own machine
and pushing (948 §§4–5, 253 §2). Both spend the credential of the person whose
machine ran `discobox run`.

That is right for a person at a terminal, and wrong for a box nobody is
watching:

- **A detached create cannot finish.** Under `ask`, a client with no
  interactive input fails before it invokes a credential helper (253 §2). A
  dispatcher that starts a box from a webhook or a schedule, or `admin box
  create` (which never lends, 253 §1), leaves the box `awaiting_source` until
  a person attaches.
- **The read is attributed to whoever launched.** Saving `lend` or `local`
  makes the dispatcher work, but every private source is then read with one
  person's credential, which reaches everything that person can read, for
  every agent role the dispatcher starts. The box itself was given a
  narrower credential that could read the same repository.
- **A box holding a credential for its source still waits for a person.**
  Its binding already lets it run `git fetch origin` through the proxy the
  moment it starts; only the pool's copy, made before the box runs, cannot
  use it.

948 lends a credential "only while a person is there to answer it", and
rejected the pool holding a credential of its own (0128, 545 §1). Neither
objection is to a credential the box has already been granted: a binding is
its own consent (880 §5), its routes are static, and the pool already resolves
it for the box's proxy.

## Decision

### 1. A pull refused for a credential is retried with an admitting binding

When the pool's anonymous pull of a source fails with an auth challenge, and
before the source is recorded `needs_credential`, the pool retries the pull
once with a **pull binding**: a binding in force for this sandbox whose
effective routes admit both requests a fetch makes against the source's
remote, as `secretroute.Decide` judges them for the proxy:

- `GET https://{host}/{path}/info/refs?service=git-upload-pack`
- `POST https://{host}/{path}/git-upload-pack`

where `{host}/{path}` is the source's normalized HTTPS remote, the URL the pull
fetches (948 §2). A blocked route refuses as it does in the proxy. Admitting
`info/refs` alone is not enough.

If no binding admits both, nothing changes: the source is recorded
`needs_credential` and a client answers it as 948 §4 and 253 §2 say.

If more than one binding admits both, the pool picks the narrowest one, the
one at the most specific level (880 §2). It breaks a tie by binding ID so that
the same box always makes the same choice. The choice is recorded (§4), and
nothing tries the others.

The anonymous attempt stays first. A public remote never spends a credential,
and the pull's existing failure results (`missing_commit`, `unreachable`)
are unchanged.

### 2. The pull spends the binding as the box's proxy would

The pool agent resolves the binding's secret through the resolver its proxy
uses (`resolve-sandbox-secret`), for this sandbox and this binding, with the
same renewal: an expiring OAuth token or GitHub App installation token is
renewed exactly as it would be for the proxy. Only secrets the resolver emits
a token for qualify (0031: `Value.Token`), and a binding whose secret has no
token is not a pull binding.

The token reaches git the way a lent credential does today
(`PullRequest.Credential`). It goes through the pull's `GIT_ASKPASS` helper and
the process environment only, inside that pull. It is never written to the
cache's configuration, a credential store, a resource, an event or a log, and
it is gone when the pull returns.

The username is `x-access-token` unless the secret records a non-secret
`gitUsername`. GitHub accepts any username with a token, and Forgejo and Gitea
want the token's own account. The field is set at secret create
and update, and shown in the secret's summary.

A pull refused with the binding (401/403) is a rejection of that secret,
recorded as the proxy records one (0132), including its one forced renewal and
retry. The source is then recorded `needs_credential`, as if no binding
admitted it, so a person can still deliver it.

### 3. What the pull may reach is still what the create named

948 §6 holds. The pull fetches only the remote named by the source's cache
key, and only into that cache. The binding does not widen it: a binding whose
routes admit some other repository is not a pull binding for this source, and
nothing here lets a box's create name a remote in order to spend a binding on
it that it could not already spend through its own proxy.

A sandbox creating a sandbox may give the new box only `Use` under a
`Delegate` it holds (880 §3). The pool therefore pulls with a credential the
creating box could already have fetched the same remote with, and the bytes
move once instead of through the creating box's proxy, which is 948 §6's
argument again.

### 4. It is audited as the box's own fetch

The pool's HTTP audit records the pull's two requests under the sandbox and
the binding they spent (880 §6), as if the box's proxy had sent them. The
source's delivery record says how it was delivered: `pulled` (anonymous),
`pulled_with_binding` (and the binding ID), `lent` or `pushed`. Whoever reads
a box's history can tell which credential put its source in the cache.

### 5. Clients are unchanged, and a person still wins

`ask`, `lend` and `local` mean what 253 says. A client never sees a source
the pool delivered with a binding, because the source is never owed. A client
that is present and holds the commit still pushes first (948 §4), because its
push needs no credential at all. `admin box create` gains detached delivery of
private sources by giving bindings, and still never lends.

## Not decided here

- **Refreshing the cache after create** (26-11-24-142). A refresh asked for by
  a box could spend its pull binding the same way; that ADR's credential
  choice is its own.
- **A pull-only binding.** A binding that exists only to fill the cache and is
  never handed to the box's proxy would let a box be cloned from a private
  repository it cannot fetch again. Nothing needs it yet. A read-only
  policy (two routes) bound to the box costs one more route than that.
- **SSH remotes.** The pull is HTTPS only (948 §2) and so is this.

## Alternatives rejected

- **A pull secret named on the create, apart from the box's bindings.**
  This is a second consent path, with its own validation, audit and
  delegation rules, for a credential whose use is narrower than a binding's.
  It would also let a create fill a cache with a secret the box itself was
  never given, which is the pool-held credential that 0128 and 545 §1 refused.
- **Pulling through the box's proxy, as the box.** This reuses every check
  verbatim. But the proxy authenticates a sandbox by its client certificate
  (0126 §7, 26-10-08-561 §2), the box does not exist yet when its source is
  pulled, and the pool agent would have to present a sandbox's identity it
  does not hold. Resolving and judging with the proxy's own code (§§1–2) gives
  the same answer without the impersonation.
- **Save `lend` on the dispatcher's client.** This needs no change, and it is
  what callers do until this lands. But every private source is then read
  with one person's credential for every role the dispatcher starts, and a
  `local` client moves the history through its own link (948's first cost).
- **Clone inside the box instead (`--no-source`).** This needs no change, and the
  clone goes through the binding. But it gives up the cache, so every box
  moves the whole history, and it gives up the box's `discobox` remote,
  `discobox push` and the reported diff base (545 §6).
- **Try every admitting binding in turn.** A refused secret is a rejection to
  record and renew, not a cue to try the next credential. Spending a
  second credential for the same request is the "route around a refusal"
  that bindings exist to stop.

## Consequences

- A box created detached, by a dispatcher, by `admin box create` or by
  another box, from a private HTTPS remote, is delivered without a client
  when one of its bindings could fetch that remote. It no longer parks
  `awaiting_source` waiting for a person.
- The credential that reads a box's source is the credential the box works
  with, not its launcher's. A deployment that gives each agent role its own
  forge account or App reads with that role's reach as well as pushing with it.
- Write identity and read identity can be different grants. A box bound
  read-only to its source (a reviewer, a verifier) is delivered with that
  binding and still cannot push.
- A private repository pulled with a box's binding sits in a cache the
  project shares, as 948 already accepts for a lent credential and 545 for a
  push. Serving is unchanged: the origin route hides every other namespace's
  refs and allows no SHA-1 wants (`pool-agent/githttp/backend.go`), so a box
  reaches only its own namespace's refs.
- The pool agent calls the resolver for a sandbox that has not started.
  The resolver must accept a sandbox in `awaiting_source` for a binding it
  holds, and must refuse every other state that it refuses today.

## Implementation

- `pool-agent/gitcache/pull.go`: none. `PullRequest.Credential` already
  carries a username and password into the askpass helper.
- Pool agent, at create (the caller of `Store.Pull`): on `NeedsCredential`,
  load the sandbox's effective bindings, choose with `secretroute.Decide`
  against the two fetch requests (§1), resolve, then pull again with
  `Credential` set. Record the rejection on 401/403 as the proxy does.
- `sourcecache.Delivery` / the source's delivery record: add the method and
  binding ID (§4).
- Secrets: an optional non-secret `gitUsername` on token, oauth and
  github-app secrets. Expose it in the CLI (`--git-username`), the TUI card and
  the OpenAPI enum and properties.
- Resolver: admit `awaiting_source` sandboxes (Consequences).
- Docs: update `secrets/DESIGN.md` and the sandboxes `DESIGN.md` delivery
  table. Add a pull-only policy example (two routes) to the policy-file docs.
