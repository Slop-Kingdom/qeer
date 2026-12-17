# qeer format, version 1

This document is the complete description of what qeer writes. Anyone holding a
qeer code and a copy of this document can recover the data without the qeer
program: every primitive used here is standardised and has independent
implementations. The test vectors in `spec/vectors/` pin the exact bytes.

Status: stable. Version 1 will be decodable by every future qeer release.

## Conventions

- All integers are unsigned. Fixed-width integers are big-endian.
- `varint` is unsigned LEB128 in its shortest form, at most 10 bytes, value below 2^64.
- `||` is byte concatenation. `X[a..b]` is the byte range from `a` inclusive to `b` exclusive.
- `BLAKE3(X)` is the 32-byte BLAKE3 hash of `X`.
- `BLAKE3-KDF(C, X)` is BLAKE3 in key derivation mode with context string `C` and key material `X`, 32-byte output.
- Strings in quotes are ASCII.

## Layers

```
input file ──► payload ──► message ──► part frames ──► QR codes / text / paper
               (codec,     (suite:     (split, ID,
                metadata)   encryption  checksums)
                            or plain)
```

1. The **payload** holds the (possibly truncated, possibly compressed) data plus metadata.
2. The **message** wraps the payload in a suite: encryption, or a plain integrity hash.
3. The message is split into one or more **part frames**, each carrying a checksum.
4. Each frame is written as a QR code (text form or byte form) and optionally as a typed block on paper.

## 1. Message

| Field | Size | Value |
|---|---|---|
| magic | 2 | `0x51 0x45` ("QE") |
| version | 1 | `0x01` |
| suite | 1 | suite identifier, see below |
| suite header | depends on suite | |
| body | rest of message | |

`H` denotes the header: every byte from `magic` through the end of the suite header.
The message has no length field; its length is the total length of the reassembled frames.

### Suite registry

| ID | Name | Status |
|---|---|---|
| 0 | `plain` | no encryption, integrity hash only |
| 1 | `argon2id-blake3-xchacha20poly1305` | default |

Identifiers are never reused. A decoder that meets an unknown suite must stop and
report that a newer qeer is needed. Every decoder keeps every suite forever;
only the default used for encryption moves forward.

### Suite 0: plain

Suite header: empty.

```
body = P || BLAKE3(H || P)
```

where `P` is the payload. A decoder recomputes the hash and rejects the message on mismatch.

### Suite 1: argon2id-blake3-xchacha20poly1305

Suite header, 67 bytes:

| Field | Size | Meaning |
|---|---|---|
| `m_log2` | 1 | Argon2 memory is 2^`m_log2` KiB |
| `t` | 1 | Argon2 passes, at least 1 |
| `p` | 1 | Argon2 lanes, at least 1 |
| `salt` | 32 | random, fresh for every message |
| `commit` | 32 | key commitment |

`2^m_log2` must be at least `8 × p`.

Key schedule. `password` is the UTF-8 encoding of the password after Unicode
Normalization Form C. A password file has at most one trailing line break
(`\n` or `\r\n`) removed before normalisation.

```
ikm    = Argon2id(version 0x13, password, salt, m = 2^m_log2 KiB, t, p, tag length 32,
                  no secret, no associated data)
key    = BLAKE3-KDF("qeer 2026-12-17 suite 1 encryption key", ikm)
nonce  = BLAKE3-KDF("qeer 2026-12-17 suite 1 nonce", ikm)[0..24]
commit = BLAKE3-KDF("qeer 2026-12-17 suite 1 key commitment", ikm)
```

Body:

```
body = XChaCha20-Poly1305-Encrypt(key, nonce, associated data = H, plaintext = P)
     = ciphertext || 16-byte tag
```

The header, including `commit`, is authenticated as associated data.

Notes:

- The salt is fresh per message, so every message has its own key and nonce. The nonce is
  derived rather than stored, which saves 24 bytes without nonce reuse.
- ChaCha20-Poly1305 alone does not commit to its key: a crafted ciphertext can decrypt
  validly under two different keys. The stored commitment rules this out.
- A decoder compares `commit` in constant time **before** decrypting. A mismatch means the
  password is wrong. A matching commitment followed by a failed tag check means the message
  was altered after it was made.
- The commitment does not make guessing cheaper: each guess still costs a full Argon2 run.
- No primitive in this suite is a NIST standard.

Encoder parameters used by qeer 0.1:

| Preset | `m_log2` | memory | `t` | `p` |
|---|---|---|---|---|
| low | 18 | 256 MiB | 3 | 4 |
| default | 20 | 1 GiB | 3 | 4 |
| high | 21 | 2 GiB | 4 | 4 |
| paranoid | 22 | 4 GiB | 6 | 4 |

qeer refuses to encrypt with less than 64 MiB. Decoders should refuse parameters above a
configurable limit (qeer: 4 GiB, 64 passes by default) so that a hostile code cannot
exhaust the machine.

## 2. Payload

| Field | Size | Meaning |
|---|---|---|
| codec | 1 | `0` none, `1` Brotli |
| flags | 1 | bit 0: truncated; bit 1: name present; other bits must be 0 |
| total size | varint | length in bytes of the complete original input |
| content hash | 32 | `BLAKE3` of the complete original input |
| name length | varint | present only if flag bit 1 is set, at most 255 |
| name | name length | UTF-8 file name, present only if flag bit 1 is set |
| data | rest of payload | stored bytes, encoded with the codec |

Let `D` be the decoded data.

- If the truncated flag is clear, `len(D)` must equal total size and `BLAKE3(D)` must equal
  the content hash. Decoders verify both.
- If the truncated flag is set, `D` is a prefix of the original input and `len(D)` must be
  smaller than total size. The content hash still identifies the complete original file.

Codec registry:

| ID | Codec |
|---|---|
| 0 | none: data is `D` |
| 1 | Brotli (RFC 7932) stream of `D` |

The name is metadata only. A decoder that writes it to disk must strip any directory parts.
In suite 0 the name and every other payload field are readable without a password.

## 3. Part frames

A message `M` of length `L` is split into `N` parts, `1 ≤ N ≤ 255`. With chunk size
`s = ceil(L / N)`, part `i` (counting from 1) carries `M[(i-1)·s .. min(i·s, L)]`.
Every chunk is non-empty.

Frame layout:

| Field | Size | Value |
|---|---|---|
| frame version | 1 | `0x01` |
| count | 1 | `N` |
| index | 1 | `i`, from 1 to `N` |
| message ID | 4 | `BLAKE3(M)[0..4]` |
| chunk | variable | |
| check | 8 | `BLAKE3(all preceding frame bytes)[0..8]` |

A decoder discards frames whose check fails and reports them as damaged. It groups frames
by message ID, needs every index from 1 to `N`, concatenates the chunks in index order and
then confirms that `BLAKE3(M)[0..4]` equals the message ID.

The checks are unkeyed on purpose: they let a decoder tell a damaged or missing code apart
from a wrong password before any key is derived.

## 4. Writing frames

### 4.1 QR text form (default)

```
"QEER:" || Base45(frame)
```

Base45 is RFC 9285. Every character belongs to the QR alphanumeric set, so the whole
content is stored in alphanumeric mode at about 97 % of byte-mode density, and phone
scanner apps return it intact as text.

The Base45 alphabet contains the space character, so a text form may end in spaces.
Decoders that receive text from a person should retry with up to two trailing spaces
restored when the check fails.

### 4.2 QR byte form

```
"QEER" || frame
```

stored in QR byte mode. Slightly denser, but many phone apps mangle binary content.
The fifth byte distinguishes the forms: `0x3A` (":") for text form, `0x01` for byte form.

### 4.3 Typed form (paper)

For each frame, a header line followed by data lines:

```
QEER PART 2/5 3FA2C1D0
01 7ZK3M 0QH5T B9W2C ... 4P
02 ...
```

- Header line: `QEER PART`, then `i/N`, then the message ID as 8 uppercase hex digits.
  It starts a new block; the frame itself carries the same information.
- The frame is written in Crockford Base32: alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`,
  most significant bit first, final partial group padded with zero bits, no padding characters.
- Each data line has: the line number in decimal (counting from 1 within the block, at
  least two digits), up to 40 data characters in groups of 5 separated by single spaces,
  and a 2-character check.
- The check of a line is the top 10 bits of
  `BLAKE3-KDF("qeer 2026-12-17 typed line check", u16(line number) || ASCII(data characters))`,
  written as two Base32 characters, high 5 bits first. Data characters are taken in
  canonical form (uppercase, without spaces).
- On input, decoders treat letters case-insensitively, read `O` as `0` and `I`, `L` as `1`,
  and ignore `-` and extra whitespace. The last token of a data line is always the check.

The line checks catch typing mistakes per line; the frame check then confirms the whole block.

## 5. Decoding procedure

1. Collect frames from QR codes, text forms and typed blocks; drop damaged ones.
2. Reassemble the message (section 3).
3. Parse the header. Reject unknown magic, version or suite.
4. Suite 1: check parameter limits, derive `ikm`, compare the commitment, decrypt.
   Suite 0: verify the hash.
5. Parse the payload, decode the data, verify size and content hash when not truncated.

## 6. Versioning policy

- New suites, codecs or frame versions get new identifiers; existing ones never change meaning.
- Decoders never drop support for an identifier once released.
- Every identifier has test vectors in `spec/vectors/`, and CI decodes all of them on every change.

## 7. Test vectors

Each file in `spec/vectors/` is a list of `key: value` lines:

- `password` (absent for suite 0), `plaintext-hex`, `name`, `truncated`, `total-size`, `content-hash`
- one `qr` line per part with the text form, and optionally `typed` lines with the typed form

Vectors use low Argon2 parameters so that they run fast; the decoding procedure is identical
for any parameters.
