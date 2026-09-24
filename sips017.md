# SphinxHash v2
> Authors: C. Kusuma
>
> Status: Draft
>
> Supersedes: [[SIPS-0001](https://github.com/sphinx-core/sips/tree/main/.github/workflows/sips0001)](https://github.com/sphinx-core/sips/tree/main/.github/workflows/sips0001)
>
> License: MIT

## Overview

[SIPS-0001](https://github.com/sphinx-core/sips/tree/main/.github/workflows/sips0001) laid out the original motivation for SphinxHash: don't trust a single cryptographic hash primitive, because a single primitive is a single point of failure. This document, SIPS-0016, keeps that motivation but revisits the *construction* built to satisfy it. SIPS-0001's design carried a memory-hard key-derivation step (Argon2id) and a 1000-round mixing loop that, in practice, made the resulting hash too expensive to use in the places the protocol actually needed it most. SIPS-0016 narrows the threat model this construction defends against, and in exchange gets roughly a **4,000x** speedup with no external Argon2 dependency.

## 1. What SIPS-0001 Set Out to Solve

SIPS-0001's case against relying on a single hash function still holds and is worth restating:

- **Grover's algorithm** gives a quadratic speedup against pre-image search, cutting SHA-256's 256-bit pre-image security to an effective 128 bits under a sufficiently large quantum computer.
- **The BHT algorithm** theoretically improves quantum collision search to `O(2^(n/3))`, though this depends on quantum RAM that doesn't exist yet; without it, the achievable speedup is a much smaller `O(2^(2n/5))`.
- **Classical, non-quantum cryptanalysis is also chipping away at SHA-256.** SAT-solver-based semi-free-start collision work (Bright 2024; Li et al., EUROCRYPT 2024) has reached 39-step internal collisions — not a break of full SHA-256, but a reminder that "unbroken today" is not a permanent guarantee, especially for systems (blockchains, archival signatures) that need their hashes to stay sound for decades.

SIPS-0001's answer was to combine two independent primitives — SHA-512/256 and SHAKE256 — so that a system wouldn't go down with either one alone. That instinct was right. The execution had two problems.

## 2. What Didn't Hold Up

**The combiner was a chain, not a combiner.** SIPS-0001's `hashData` computed `chainHash1 = SHA-512/256(x)`, then `chainHash2 = SHAKE256(chainHash1)` — SHAKE256 was applied *to the output of* SHA-512/256, not independently to the input. In a chain `G(F(x))`, a collision in `F` alone (`F(x1) == F(x2)`) automatically produces `G(F(x1)) == G(F(x2))` — `G` never gets a chance to matter. The "combine two primitives so an attacker needs to break both" goal was stated in the design intent but not actually delivered by a chained construction.

**Argon2id made the hash unusable where the protocol needed it most.** SIPS-0001 ran every hash through Argon2id (19 MiB, 2 iterations, OWASP-minimum parameters) for pre-image hardening. Measured directly against those parameters: **~26ms per call.** That's fine for something called once. It is not fine for SPHINCS+ signing, which calls a tweakable hash on the order of **1.8 million times per signature** (WOTS+ chains × XMSS trees × FORS leaves). At 26ms/call with no realistic cache reuse (every call uses a distinct address), that projects to roughly **19 hours per signature** — so those call sites had no choice but to bypass SphinxHash entirely and hand-roll a separate, faster construction, defeating the point of having one project-wide, "SphinxHash-branded" hash function at all.

## 3. Narrowing the Threat Model

SIPS-0016 makes an explicit trade: it defends against exactly two attack classes, and no longer tries to defend against a third.

**In scope:**
1. **Length-extension attacks** — the class raw Merkle–Damgård hashes like plain SHA-256 are vulnerable to, where an attacker who knows `H(key||msg)` and `len(msg)` can compute `H(key||msg||pad||extra)` without knowing `key`.
2. **Collision resistance that survives either SHA-256 or SHAKE256 breaking outright** — not both needing to hold at full strength, but the construction not collapsing entirely if one of the two takes a catastrophic, MD5-style hit.

**Explicitly out of scope:**
- **Pre-image hardening beyond what SHA-256/SHAKE256 already provide natively.** This is what Argon2id existed for, and it's also what made the construction unusable at scale. 128-bit Grover-reduced pre-image security (SHA-256's own floor) is already far beyond any realistic attack budget; SIPS-0016 doesn't pay extra to widen a margin that's already this large.

This is a narrower guarantee than SIPS-0001 aimed for. It's also one SIPS-0016 can actually deliver and that the rest of the protocol can actually afford to call.

## 4. The New Construction

```
A   = SHA256(SHA256(key || 0x01 || data))     // Bitcoin-style double hash
B   = SHAKE256(key || 0x02 || data), 32 bytes // independent of A
out = SHAKE256(0x03 || A || B), Size() bytes  // concatenate, then squeeze
```

**Length-extension resistance.** `A` is a double hash — the same construction Bitcoin uses for txids and block hashes. An attacker who sees only `A` can't mount a length-extension attack, because doing so requires the raw inner digest `SHA256(key||0x01||data)`, and `A` only exposes `SHA256` *of* that digest — recovering it means inverting the outer SHA-256 call. `B` needs no such trick: SHAKE256 is a sponge construction, and a sponge's internal capacity is never exposed in its squeezed output, keyed or not.

**A real concatenation combiner, not a chain.** `A` and `B` are computed *independently* over domain-separated encodings of the same `(key, data)` — `B` does not take `A` as input — then concatenated before the final compression. A collision in `out` requires a matching pair in both `A`'s 32 bytes and `B`'s 32 bytes at once. This is the property SIPS-0001 was reaching for but didn't get from chaining: the construction stays sound if *either* SHA-256 or SHAKE256 remains secure, even if the other is later broken outright — the same "secure if either is secure" goal TLS 1.0/1.1's PRF was designed around when it mixed MD5 and SHA-1 (via XOR, which SIPS-0016 deliberately doesn't use — XOR lets a break in one side be masked by a compensating difference in the other; concatenation doesn't have that leak).

**An honest caveat.** This does *not* mean SIPS-0016 gets 256 bits of combined collision resistance. `A` and `B` are both 32 bytes (~128-bit birthday bound each), and Joux ("Multicollisions in Iterated Hash Functions," CRYPTO 2004) showed that for Merkle–Damgård hashes, concatenation's real collision-resistance floor sits close to `max(strength of A, strength of B)`, not their sum — an attacker can build a large multicollision set under the cheaper side for near-birthday cost, then birthday-search that free set against the other side. So SIPS-0016 is ~128-bit collision resistance overall, same order as either primitive alone, not ~256-bit. The value here is *robustness* — surviving one primitive's catastrophic failure — not *amplification*. 128 bits is already far past any realistic attack budget, so this doesn't cost the protocol anything in practice; it's a correction to how the guarantee should be described, not a downgrade in what's shipped.

## 5. Performance

Measured on the reference development machine:

| | v1 (SIPS-0001) | v2 (SIPS-0016) |
|---|---|---|
| Core construction | Argon2id (19 MiB, t=2) + 1000-round SHAKE256 mixing | 1 double-SHA256 + 1 SHAKE256 squeeze + 1 SHAKE256 compress |
| Cost per unique hash | ~26 ms (measured against the real Argon2id call, OWASP-minimum params) | ~1.7 – 6.2 μs (depending on input size) |
| Speedup | — | **~4,000x – ~15,000x** |
| External dependency | `golang.org/x/crypto/argon2` | none beyond `golang.org/x/crypto/sha3` |
| SPHINCS+ hot-loop impact (~1.8M calls/signature) | ~19 hours/signature — had to be bypassed with a separate hand-rolled fast path | ~3 seconds/signature — one unified code path through `common.SpxHash` |

## 6. API and Migration Notes

This is a **breaking, consensus-critical change** — every hash SIPS-0016 produces differs from SIPS-0001 for the same input, by design. `ProtocolSalt` was bumped (`"sphinx-protocol-hash-v1"` → `"...-v2"`) so v1 and v2 nodes can never silently agree on the wrong digest. Deploying this requires a coordinated protocol version bump, not a drop-in swap.

- `NewSphinxHash(bitSize, key)` now **requires a non-empty key**. SIPS-0001's example code passed `[]byte{}` — that construction reduced to Argon2id deriving from empty entropy, which SIPS-0016 rejects outright rather than silently substituting a default. Use `spxhash.ProtocolSalt` for anything that needs to be deterministic and reproducible across nodes.
- Need per-instance randomness instead (non-reproducible, one-off hashing)? Use `NewSphinxHashKeyed(bitSize)`.
- No Argon2 parameters to configure — there's no KDF step left to tune.
- The public surface (`Write`, `Sum`, `Read`, `Reset`, `GetHash`, `Size`, `EncodedSalt`, `Clone`) is unchanged from SIPS-0001, so calling code doesn't need to change beyond how the instance is constructed.

### Worked example

```go
package main

import (
	"fmt"
	"log"

	spxhash "github.com/sphinxfndorg/protocol/src/spxhash/hash"
)

func main() {
	messages := [][]byte{
		[]byte("Hello, SphinxHash!"),
		[]byte("Hello, Sphinxhash!"),
		[]byte("Hash functions are fascinating."),
	}

	for i, data := range messages {
		sphinx, err := spxhash.NewSphinxHash(256, spxhash.ProtocolSalt)
		if err != nil {
			log.Fatalf("Error creating SphinxHash for message %d: %v", i+1, err)
		}

		if _, err := sphinx.Write(data); err != nil {
			log.Fatalf("Error writing data for message %d: %v", i+1, err)
		}

		hash := sphinx.Sum(nil)
		fmt.Printf("Message %d: %s\nHash: %x\n\n", i+1, data, hash)
	}
}
```

Output (verified against this document's reference implementation):

```text
Message 1: Hello, SphinxHash!
Hash: 9c11174eb51f4a38e56a61e82d4905c0fe04dec398465131c5d95126f89d0030

Message 2: Hello, Sphinxhash!
Hash: 6757f52d7be3d09c9dcc7ef8796296ac94da50473f8140df1fadc4f3fadacc09

Message 3: Hash functions are fascinating.
Hash: 0898bd10619e976f9ef970f684616cb8ac279ba1bdbcec33364647411ff6940c
```

Every output is 32 bytes for `bitSize=256`, as expected — note these values will **not** match a SIPS-0001 (v1) hash of the same messages; that's the point of the version bump.

## 7. Structure

**LRU Cache.** Unchanged in shape from SIPS-0001: a fixed-capacity, thread-safe cache keyed by `CacheKey` (`[32]byte`), evicting least-recently-used entries. `Get`/`Put` return and store defensive copies so a caller mutating a returned slice can't corrupt the cache. `CacheKey` itself is now derived from a domain-separated double-SHA256 of `(key, data)` rather than a keyed HMAC-SHA-512/256, matching the rest of the v2 construction.

**SphinxHash.** `NewSphinxHash` / `NewSphinxHashKeyed` build an instance around a single `key` field (SIPS-0001 tracked a separate `salt` and Argon2-derived `saltEntropy`; v2 has no KDF step, so there's only one value to track). `GetHash` checks the LRU cache first, falling through to `hashData` — the `A`/`B`/concatenation construction described in Section 4 — on a miss.

## 8. Future Work

[SIPS-0001](https://github.com/sphinx-core/sips/tree/main/.github/workflows/sips0001) flagged an intent to eventually replace SHA-256 with a lattice-based hash function paired with SHAKE256, since lattice problems are believed resistant to known quantum algorithms in a way SHA-256 (via Grover) is not. That direction is unaffected by this revision and remains a separate, future SIPS — SIPS-0016 is scoped to fixing what SIPS-0001's *combiner* got wrong, not to changing which primitives sit inside it.

## References

- [SIPS-0001](https://github.com/sphinx-core/sips/tree/main/.github/workflows/sips0001)
- Joux, A. (2004). [["Multicollisions in Iterated Hash Functions, Application to Cascaded Constructions."](https://link.springer.com/chapter/10.1007/978-3-540-28628-8_19)](https://link.springer.com/chapter/10.1007/978-3-540-28628-8_19) CRYPTO 2004.
- Boneh, D., Boyen, X. (2006). [["On the Impossibility of Efficiently Combining Collision Resistant Hash Functions."](https://eprint.iacr.org/2005/015)](https://eprint.iacr.org/2005/015) CRYPTO 2006.
- Bright, C. et al. (2024). [["SHA-256 Collision Attack with Programmatic SAT."](https://arxiv.org/html/2406.20072v1)](https://arxiv.org/html/2406.20072v1)
- [[RFC 9106 — Argon2 Memory-Hard Function](https://www.rfc-editor.org/rfc/rfc9106.html)](https://www.rfc-editor.org/rfc/rfc9106.html) (referenced for historical context on SIPS-0001's parameters; no longer a SIPS-0016 dependency)
- [[Guarding Against Cryptanalytic Breakthroughs: Combining Multiple Hash Functions](https://crypto.stackexchange.com/questions/270/guarding-against-cryptanalytic-breakthroughs-combining-multiple-hash-functions/328#328)](https://crypto.stackexchange.com/questions/270/guarding-against-cryptanalytic-breakthroughs-combining-multiple-hash-functions/328#328)