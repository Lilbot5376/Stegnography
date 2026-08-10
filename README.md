# StegoCrypt — AES-Encrypted Image Steganography

A image steganography tool that hides secret messages inside PNG images using
**LSB (Least Significant Bit) embedding**, with the message **AES-256-GCM
encrypted** before it ever touches the image. Includes a built-in
**steganalysis (detection) module** to demonstrate the defensive side too.

## Why encryption on top of LSB?

Plain LSB steganography is trivially defeated — anyone who suspects an image
has hidden data can extract the raw bits with basic tools. Encrypting the
payload with a password-derived AES-256 key *before* embedding means that
even if someone detects and extracts the hidden bit stream, they get useless
ciphertext without the password. AES-GCM also provides integrity checking:
decryption fails cleanly (rather than returning garbled data) if the wrong
password is used or the stego image is tampered with.

## Features

- 🔒 **Encode**: hide a text message inside a PNG, encrypted with a password
- 🔓 **Decode**: extract and decrypt the hidden message (wrong password → clean error)
- 📦 **Capacity calculator**: shows max bytes embeddable before you try
- 📊 **PSNR metric**: quantifies how imperceptible the change is (40+ dB = visually identical)
- 🕵️ **Steganalysis**: chi-square "Pairs of Values" test to flag whether an image
  likely contains LSB-hidden data — useful for showing the detection/defensive angle

## How it works

```
Plaintext message
      │
      ▼
AES-256-GCM encrypt (key derived from password via PBKDF2-HMAC-SHA256, 200k iterations)
      │
      ▼
[salt | nonce | tag | ciphertext]  ← this whole blob is the "payload"
      │
      ▼
Convert payload to bits, prepend a 32-bit length header
      │
      ▼
Overwrite the LSB of each R/G/B channel value across the image's pixels
      │
      ▼
Stego PNG (visually identical to original)
```

Decoding just reverses this: read LSBs → reconstruct payload bytes → AES-GCM decrypt.

## Design decisions worth knowing (good interview talking points)

- **PNG only, not JPEG.** JPEG's lossy compression would destroy the LSB data
  during the compression step. Steganography needs a lossless format.
- **AES-GCM over AES-CBC.** GCM is authenticated encryption — it detects
  tampering/wrong passwords instead of silently decrypting to garbage.
- **PBKDF2 with 200k iterations** for key derivation, to make brute-forcing
  the password computationally expensive.
- **32-bit length header** embedded first so the decoder knows exactly how
  many bits to read, rather than scanning the whole image.
- **Chi-square steganalysis** detects LSB tampering more reliably as more of
  an image's capacity is used — a small hidden message in a large image is
  much harder to statistically detect than a message filling most of the
  capacity. This is a known real-world limitation worth mentioning if asked.

## Setup

```bash
pip install -r requirements.txt
streamlit run app.py
```

Then open the local URL Streamlit prints (usually `http://localhost:8501`).

## Project structure

```
stego-project/
├── crypto_utils.py   # AES-GCM encrypt/decrypt + PBKDF2 key derivation
├── stego_core.py      # LSB embed/extract, capacity calc, PSNR, steganalysis
├── app.py              # Streamlit GUI (Encode / Decode / Detect tabs)
├── requirements.txt
└── README.md
```

## Possible extensions

- Support hiding files (images/docs), not just text
- Randomize/scramble the bit-embedding order using a password-derived seed
  instead of sequential pixels (harder to detect and extract without the key)
- Add DCT-domain embedding to support JPEG cover images
- Compare against an established tool like StegExpose for the steganalysis benchmark
