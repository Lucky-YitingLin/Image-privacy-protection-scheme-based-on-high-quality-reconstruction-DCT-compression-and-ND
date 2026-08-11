# Reproduction Notes

This repository is a research-oriented implementation of the direct RGB encryption path in the accompanying paper, not a claim of bit-identical compatibility with the authors' MATLAB environment. The source is available as [the included paper PDF](paper/lin-et-al-2024.pdf).

## Paper-to-code mapping

| Paper section | Status in this repository | Primary implementation |
| --- | --- | --- |
| Sec. 1.1, Eq. (1): 2D Logistic-Sine-Coupling Map (2D-LSCM) | Implemented | `lscm_2d` |
| Sec. 2.1, Eqs. (10)-(13): SHA-256 interference and sequence generation | Implemented | `hash_interference`, `disturbed_parameters`, `generate_sequences` |
| Sec. 2.7, Eqs. (39)-(47): Rubik's Cube permutation and XOR masking | Implemented | `rubik_permute_channel`, `rubik_unpermute_channel` |
| Sec. 2.8, Eqs. (48)-(53): reversible filtering diffusion | Implemented | `filter_kernel_from_s3`, `filter_diffuse_channel`, `filter_undiffuse_channel` |
| Sec. 3.2: entropy, NPCR/UACI, adjacent-pixel correlation | Implemented as diagnostics | `papercrypt.metrics` and `papercrypt analyze` |
| Secs. 2.2-2.6: YCbCr, 4:2:0, DCT, quantization, DC/AC coding, binary reconstruction | Not implemented | Deliberately out of scope |

## Explicit reconstruction choices

Several details needed for an executable implementation are missing or ambiguous in the paper. The following choices are intentional, serialised in `CipherMetadata.profile`, and covered by tests.

1. **2D-LSCM scalarization.** Eq. (1) has a two-dimensional state, while Eq. (13) treats `2D-LSCM(...)` as one sequence. The default uses the `x` component; `y` is available through `ReproductionProfile(scalar_component="y")` and `papercrypt encrypt --component y`.

2. **Real-to-integer conversion.** Sec. 2.7 requires sequence values in the 8-bit range but does not print a conversion formula. The profile uses `floor(abs(sample) * 10^14) mod 256` for `S1` and `S2`.

3. **96-bit filter-key packing.** Eq. (13) supplies 32 tail samples for `S3`, but Sec. 2.8 subsequently asks for 96 bits. Each tail sample is mapped to `floor(abs(sample) * 10^14) mod 8`, encoded as a three-bit value, concatenated, and split into three 32-bit words.

4. **Rubik direction.** The direction wording is not presented as a complete truth table. This implementation consistently maps even parity to left/up and odd parity to right/down. Paper row/column numbering is one-based, so the first row/column receives the non-reversed XOR mask.

5. **Iteration count.** The algorithm introduces `Iteration_max` without assigning a universal numeric value. The default is one iteration and is configurable.

6. **Filtering boundary.** Sec. 2.8 says top/left neighbors are extended in the opposite direction, but does not specify an invertible indexing rule. The profile uses zero contribution for unavailable causal neighbors. Interior pixels follow the printed recurrence, and the inverse uses the same boundary convention.

7. **Plaintext serialization.** The paper says to SHA-256 hash the plaintext image without defining source-file bytes versus pixel bytes. The implementation hashes contiguous RGB `uint8` pixel bytes, so container metadata does not alter the sequence.

8. **Metadata transport.** Plaintext-dependent sequence generation makes the plaintext digest unavailable to a receiver before decryption. The code writes a non-secret `<cipher-image>.json` sidecar containing the digest, image shape, and profile. The six key values are never written to that sidecar.

## Scope and security implications

The direct path intentionally skips the paper's compression/reconstruction stages. Implementing them as though all unspecified binary coding conventions were known would create a misleading compatibility claim. The file API therefore encrypts ordinary RGB images directly and restricts ciphertext and recovered output to lossless formats.

The sidecar digest is checked after decryption by default. That makes wrong keys and accidental corruption visible, but it is not an authentication tag: an attacker can alter unauthenticated ciphertext and metadata together. This academic chaotic image cipher is suitable for reproduction and cryptanalysis experiments only. Use an independently reviewed authenticated-encryption scheme such as AES-GCM or ChaCha20-Poly1305 for real systems.
