# PaperCrypt: direct-encryption reproduction of Lin et al. (2024)

[中文说明](README.zh-CN.md) · [Reproduction notes](docs/REPRODUCTION_NOTES.md) · [Included paper PDF](docs/paper/lin-et-al-2024.pdf)

PaperCrypt is a small, executable research reproduction of the direct image-encryption path described in:

> Yiting Lin, Zhiyu Xie, Tingting Chen, Xiyuan Cheng, and Heping Wen, “Image privacy protection scheme based on high-quality reconstruction DCT compression and nonlinear dynamics,” *Expert Systems with Applications*, 257 (2024), article 124891. [https://doi.org/10.1016/j.eswa.2024.124891](https://doi.org/10.1016/j.eswa.2024.124891)

The project is intended for developers and researchers who want to inspect, reproduce, and statistically evaluate the paper's chaotic image-encryption stages in Python. It is not presented as the authors' original MATLAB source or as a production cryptosystem.

## Scope

The implemented path accepts a canonical RGB uint8 image and applies the following stages:

1. SHA-256 plaintext correlation and six overlapping interference values (paper Sec. 2.1, Eqs. (10)-(12)).
2. Two 2D Logistic-Sine-Coupling Map (2D-LSCM) sequences (Eq. (1) and Eq. (13)).
3. Parity-controlled Rubik-style row and column cyclic shifts (Sec. 2.7, Eqs. (39)-(43)).
4. Normal/reversed sequence XOR masks (Eqs. (44)-(47)).
5. A reversible 2x2 filtering diffusion recurrence (Sec. 2.8, Eqs. (48)-(53)).

~~~mermaid
flowchart LR
    P[RGB uint8 plaintext] --> H[SHA-256 interference]
    H --> S[2D-LSCM S1/S2/S3]
    P --> R[Rubik shifts and XOR]
    S --> R
    R --> F[2x2 filtering diffusion]
    F --> C[Lossless RGB ciphertext]
    H --> M[JSON sidecar: digest, shape, profile]
~~~

The paper's compression branch (RGB to YCbCr, 4:2:0 sampling, 8x8 DCT, quantization, DC/AC extraction, DPCM, zig-zag scanning, RLE, entropy coding, and compressed-matrix reconstruction) is deliberately not implemented. The paper does not specify enough binary serialization detail for a responsible bit-compatible implementation of that branch. The boundary is documented in [docs/REPRODUCTION_NOTES.md](docs/REPRODUCTION_NOTES.md).

## Reproduction policy

The article leaves several implementation choices open. PaperCrypt makes each one explicit in ReproductionProfile and stores the active profile in the metadata sidecar:

- 2D-LSCM scalarization: x by default; y is selectable.
- Real-to-byte mapping: floor(abs(sample) * 10^14) mod 256.
- Filter-key packing: 32 tail samples become 32 three-bit residues, then three 32-bit words.
- Rubik direction: even parity means left/up; odd parity means right/down.
- Iteration_max: one iteration by default, configurable with --iterations.
- Filtering boundary: deterministic zero contribution for unavailable causal neighbors.
- Plaintext hash input: contiguous RGB pixel bytes, independent of PNG/JPEG container metadata.

These conventions make the result deterministic and reversible, but they should not be advertised as bit-for-bit reproduction of an unpublished implementation until the missing conventions are confirmed by the paper authors.

## Requirements and installation

- Python 3.10 or newer.
- NumPy 1.24 or newer.
- Pillow 10 or newer.
- Pytest 8 or newer for the test suite.

Clone the repository and install it in an isolated environment:

~~~bash
git clone https://github.com/Lucky-YitingLin/Image-privacy-protection-scheme-based-on-high-quality-reconstruction-DCT-compression-and-ND.git
cd Image-privacy-protection-scheme-based-on-high-quality-reconstruction-DCT-compression-and-ND
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# POSIX shells:      source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
~~~

Install test dependencies when developing:

~~~bash
python -m pip install -e ".[test]"
python -m pytest -q
~~~

## Command-line usage

### 1. Generate and protect a key

~~~bash
papercrypt generate-key -o key.json
~~~

The six values in key.json are secret key material. Keep the file private and do not commit it. The repository's .gitignore already excludes the conventional filename.

### 2. Encrypt a lossless RGB image

~~~bash
papercrypt encrypt input.png artifacts/cipher.png --key-file key.json
~~~

The command writes:

~~~text
artifacts/cipher.png
artifacts/cipher.png.json
~~~

The sidecar contains the plaintext SHA-256 digest, shape, and reproduction profile; it does not contain the key. Ciphertext output must use a lossless extension: .png, .bmp, .tif, or .tiff. JPEG is rejected because its lossy quantization changes encrypted samples.

### 3. Decrypt and verify

~~~bash
papercrypt decrypt artifacts/cipher.png artifacts/restored.png --key-file key.json
~~~

Decryption verifies the recovered pixel digest by default. A wrong key, altered image, or incompatible sidecar exits with an error. --no-verify is available only for diagnostics when intentionally inspecting failed output.

### 4. Reproduce alternative profile choices

~~~bash
papercrypt encrypt input.png artifacts/cipher-y.png \
  --key-file key.json --component y --iterations 3 --chaos-scale 100000000000000
~~~

The profile is persisted in cipher-y.png.json, so the decrypt command does not need the iteration or component flags.

### 5. Inspect cryptanalysis statistics

~~~bash
papercrypt analyze artifacts/cipher.png
papercrypt analyze artifacts/cipher.png --samples 3000 --seed 0
~~~

The report includes per-channel entropy and horizontal, vertical, diagonal, and anti-diagonal adjacent-pixel correlation. To calculate NPCR/UACI, provide a same-shaped comparison image. For a differential-attack experiment, that image should be a second ciphertext generated after changing one plaintext pixel:

~~~bash
papercrypt analyze artifacts/cipher-a.png --reference artifacts/cipher-b.png
~~~

The command reports percentages per RGB channel. It does not claim that comparing a plaintext directly with its ciphertext is an NPCR/UACI experiment.

## Python API

~~~python
import numpy as np
from PIL import Image

from papercrypt import (
    KeyMaterial,
    ReproductionProfile,
    decrypt_array,
    encrypt_array,
)

plain = np.asarray(Image.open("input.png").convert("RGB"), dtype=np.uint8)
key = KeyMaterial(
    0.73123456789012,
    0.21765432109876,
    0.39876543210987,
    0.61345678901234,
    0.18765432101234,
    0.28765432101234,
)

cipher, metadata = encrypt_array(plain, key, ReproductionProfile(iterations=1))
restored = decrypt_array(cipher, key, metadata)
assert np.array_equal(plain, restored)
~~~

For file workflows, use encrypt_file and decrypt_file; they normalize Pillow inputs to RGB, create parent directories, write the sidecar, and enforce lossless output. The lower-level functions lscm_2d, hash_interference, generate_sequences, rubik_permute_channel, filter_diffuse_channel, and their inverse/diagnostic counterparts are exported for experiments.

## Statistical evaluation API

~~~python
from papercrypt import channel_entropy, differential_statistics, image_statistics

entropy = channel_entropy(cipher)  # three Shannon entropy values in bits
report = image_statistics(cipher)  # entropy plus four correlation directions
delta = differential_statistics(cipher_a, cipher_b)  # NPCR/UACI percentages
~~~

The formulas follow the paper's Section 3.2 conventions. For very small or constant images, a correlation coefficient can be mathematically undefined; JSON reports encode that value as null.

## Repository layout

~~~text
docs/
  paper/lin-et-al-2024.pdf       # paper supplied with the repository
  REPRODUCTION_NOTES.md          # paper-to-code mapping and explicit assumptions
src/papercrypt/
  core.py                        # key schedule, 2D-LSCM, permutation, diffusion, I/O
  metrics.py                     # entropy, NPCR, UACI, and correlation diagnostics
  cli.py                         # papercrypt command-line interface
  __init__.py                    # public API and package version
  __main__.py                    # python -m papercrypt entry point
tests/
  test_core.py                   # round-trip, metadata, and file behavior tests
  test_metrics.py                # statistical metric tests
~~~

The repository does not redistribute the USC-SIPI image dataset used in the paper. Download any benchmark images from their original source and check their terms before redistribution.

## Security, licensing, and citation

This project is for academic reproduction and cryptanalysis experiments. It is not a replacement for standardized authenticated encryption such as AES-GCM or ChaCha20-Poly1305. The construction is deterministic for the same key, plaintext pixels, and profile; it has no standard AEAD tag, and the sidecar digest is not an authenticated integrity mechanism. Do not use it to protect production data without an independent security review.

The repository code and documentation are distributed under the [Apache License 2.0](LICENSE). The license of this implementation does not by itself settle any patent, publication, dataset, or third-party image rights; perform the appropriate review before commercial use or redistribution.

If you use the implementation, cite the original article (also recorded in [CITATION.cff](CITATION.cff)):

~~~text
Y. Lin, Z. Xie, T. Chen, X. Cheng, and H. Wen, “Image privacy protection scheme
based on high-quality reconstruction DCT compression and nonlinear dynamics,”
Expert Systems with Applications, vol. 257, 124891, 2024.
DOI: 10.1016/j.eswa.2024.124891
~~~

## Project version note

This open-source code may contain minor version differences due to personnel changes, laboratory relocations, equipment damage, and other factors. It may be an early demo version or an intermediate version from an iterative repair process, but the core ideas and implementation methods corresponding to the project remain consistent.
