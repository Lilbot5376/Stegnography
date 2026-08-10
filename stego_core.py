"""
stego_core.py
--------------
LSB (Least Significant Bit) steganography engine.

Design notes:
- We use a 32-bit header to store the length (in bytes) of the hidden
  payload, so extraction knows exactly when to stop reading bits.
- We only touch the LSB of each channel value -> max pixel change is 1,
  which is imperceptible to the human eye.
- PNG (lossless) only. JPEG's compression would destroy the hidden bits.
"""

import numpy as np
from PIL import Image

HEADER_BITS = 32  # bits used to store payload length (supports up to ~536MB)


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def get_capacity_bytes(image: Image.Image) -> int:
    """Max number of payload bytes (excluding header) that can be hidden."""
    w, h = image.size
    channels = 3  # we only use R, G, B — alpha (if present) is left untouched
    total_bits = w * h * channels
    usable_bits = total_bits - HEADER_BITS
    return max(usable_bits // 8, 0)


def encode_data(image: Image.Image, payload: bytes) -> Image.Image:
    """
    Embeds `payload` (already-encrypted bytes) into the image using LSB.
    Returns a new PIL Image — original is not modified in place.
    """
    image = image.convert("RGB")
    arr = np.array(image)
    flat = arr.reshape(-1)  # flatten to 1D array of uint8 pixel channel values

    capacity = get_capacity_bytes(image)
    if len(payload) > capacity:
        raise ValueError(
            f"Message too large for this image. "
            f"Max capacity: {capacity} bytes, message needs: {len(payload)} bytes."
        )

    # Build header (32-bit big-endian length) + payload, convert all to bits
    header = len(payload).to_bytes(4, byteorder="big")
    all_bits = _bytes_to_bits(header + payload)

    # Overwrite the LSB of each needed pixel channel value
    flat[: len(all_bits)] = (flat[: len(all_bits)] & 0xFE) | all_bits

    stego_arr = flat.reshape(arr.shape)
    return Image.fromarray(stego_arr, mode="RGB")


def decode_data(image: Image.Image) -> bytes:
    """
    Extracts the hidden payload (still encrypted) from a stego image.
    """
    image = image.convert("RGB")
    arr = np.array(image)
    flat = arr.reshape(-1)

    # Read header first (32 bits) to get payload length
    header_bits = flat[:HEADER_BITS] & 1
    payload_len = int.from_bytes(_bits_to_bytes(header_bits), byteorder="big")

    total_payload_bits = payload_len * 8
    if HEADER_BITS + total_payload_bits > flat.size:
        raise ValueError("Corrupted header or this image contains no hidden data.")

    payload_bits = flat[HEADER_BITS: HEADER_BITS + total_payload_bits] & 1
    return _bits_to_bytes(payload_bits)


def chi_square_steganalysis(image: Image.Image) -> dict:
    """
    Very simple LSB steganalysis using a chi-square style test.

    Idea: in a natural, un-modified image, pixel values that differ only in
    their LSB (i.e. pairs of values like 2k and 2k+1, called "Pairs of
    Values") tend to occur at noticeably different frequencies. LSB
    embedding pushes these paired frequencies toward becoming roughly
    EQUAL to each other, because embedding flips LSBs close to randomly.

    This is a lightweight heuristic for a portfolio project, not a
    production-grade detector -- real steganalysis tools (e.g. StegExpose)
    use more robust statistics.
    """
    image = image.convert("RGB")
    arr = np.array(image).reshape(-1)

    # Build histogram of all 256 possible byte values
    hist, _ = np.histogram(arr, bins=256, range=(0, 256))

    chi_sq = 0.0
    pairs_checked = 0
    for k in range(128):
        v0, v1 = hist[2 * k], hist[2 * k + 1]
        expected = (v0 + v1) / 2.0
        if expected > 0:
            chi_sq += ((v0 - expected) ** 2) / expected
            chi_sq += ((v1 - expected) ** 2) / expected
            pairs_checked += 1

    # Lower chi-square => paired frequencies are more "equalized" => more
    # likely to contain LSB-embedded data. This threshold is empirical/
    # illustrative, tuned loosely for typical photo-sized images.
    avg_chi_sq = chi_sq / max(pairs_checked, 1)
    likely_stego = avg_chi_sq < 5.0

    return {
        "chi_square_score": round(avg_chi_sq, 3),
        "likely_contains_hidden_data": likely_stego,
        "note": "Heuristic result — lower score suggests LSB-style tampering. "
                "Not a definitive proof.",
    }


def calculate_psnr(original: Image.Image, stego: Image.Image) -> float:
    """
    Peak Signal-to-Noise Ratio between original and stego image.
    Higher = less distortion (LSB stego typically scores 50+ dB, which is
    considered visually indistinguishable).
    """
    orig_arr = np.array(original.convert("RGB")).astype(np.float64)
    stego_arr = np.array(stego.convert("RGB")).astype(np.float64)

    mse = np.mean((orig_arr - stego_arr) ** 2)
    if mse == 0:
        return float("inf")

    max_pixel = 255.0
    psnr = 20 * np.log10(max_pixel / np.sqrt(mse))
    return round(psnr, 2)
