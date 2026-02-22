> Authors: C. Kusuma

> License: MIT

> Status: Revision

> Based on: [sips0002](https://github.com/sphinx-core/sips/tree/main/.github/workflows/sips0002) HashTree Signature (Original)


This document revises the original SIPS-0002 specification for SPHINCS+ HashTree signatures. While the original implementation introduced Merkle tree integration for signature management, this revision introduces a compact proof protocol that eliminates the need to transmit full SPHINCS+ signatures (35KB) across the network. Instead, it enables verification through cryptographic commitments bound to the signer's public key.
