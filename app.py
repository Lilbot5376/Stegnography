"""
app.py
-------
Streamlit front-end for the AES + LSB Image Steganography tool.

Run with:  streamlit run app.py
"""

import io
from PIL import Image
import streamlit as st

from crypto_utils import encrypt_message, decrypt_message
from stego_core import (
    encode_data,
    decode_data,
    get_capacity_bytes,
    calculate_psnr,
    chi_square_steganalysis,
)

st.set_page_config(page_title="StegoCrypt — Image Steganography", page_icon="🔐", layout="wide")

st.title("🔐 StegoCrypt")
st.caption("AES-256-GCM encryption + LSB image steganography, with a built-in steganalysis detector.")

tab_encode, tab_decode, tab_detect = st.tabs(["🔒 Encode", "🔓 Decode", "🕵️ Detect (Steganalysis)"])

# ---------------------------------------------------------------------------
# ENCODE TAB
# ---------------------------------------------------------------------------
with tab_encode:
    st.subheader("Hide an encrypted message inside an image")

    cover_file = st.file_uploader("Upload a cover image (PNG recommended)", type=["png", "bmp"], key="enc_upload")

    if cover_file:
        cover_image = Image.open(cover_file)
        st.image(cover_image, caption="Cover image", width=300)

        capacity = get_capacity_bytes(cover_image)
        st.info(f"📦 Capacity: this image can hold up to **{capacity:,} bytes** "
                f"(~{capacity:,} characters) of encrypted payload.")

        message = st.text_area("Secret message", height=120, placeholder="Type the message you want to hide…")
        password = st.text_input("Password (used to encrypt the message)", type="password")

        if st.button("Encrypt & Embed", type="primary", disabled=not (message and password)):
            try:
                encrypted_blob = encrypt_message(message, password)

                if len(encrypted_blob) > capacity:
                    st.error(
                        f"❌ Encrypted message ({len(encrypted_blob)} bytes) exceeds this "
                        f"image's capacity ({capacity} bytes). Use a larger image or a shorter message."
                    )
                else:
                    stego_image = encode_data(cover_image, encrypted_blob)

                    psnr = calculate_psnr(cover_image, stego_image)
                    st.success(f"✅ Message hidden successfully. PSNR: **{psnr} dB** "
                               f"(higher is better — 40+ dB is visually indistinguishable).")

                    col1, col2 = st.columns(2)
                    with col1:
                        st.image(cover_image, caption="Original", width=280)
                    with col2:
                        st.image(stego_image, caption="Stego image (contains hidden data)", width=280)

                    buf = io.BytesIO()
                    stego_image.save(buf, format="PNG")
                    st.download_button(
                        "⬇️ Download stego image",
                        data=buf.getvalue(),
                        file_name="stego_output.png",
                        mime="image/png",
                    )
            except Exception as e:
                st.error(f"❌ {e}")

# ---------------------------------------------------------------------------
# DECODE TAB
# ---------------------------------------------------------------------------
with tab_decode:
    st.subheader("Extract & decrypt a hidden message")

    stego_file = st.file_uploader("Upload a stego image", type=["png", "bmp"], key="dec_upload")

    if stego_file:
        stego_image = Image.open(stego_file)
        st.image(stego_image, caption="Uploaded image", width=300)

        dec_password = st.text_input("Password", type="password", key="dec_pass")

        if st.button("Extract & Decrypt", type="primary", disabled=not dec_password):
            try:
                encrypted_blob = decode_data(stego_image)
                plaintext = decrypt_message(encrypted_blob, dec_password)
                st.success("✅ Message recovered:")
                st.code(plaintext, language=None)
            except Exception as e:
                st.error(f"❌ {e}")

# ---------------------------------------------------------------------------
# DETECT TAB
# ---------------------------------------------------------------------------
with tab_detect:
    st.subheader("Check whether an image likely contains LSB-hidden data")
    st.caption("Uses a chi-square 'Pairs of Values' heuristic — no password needed, since this only "
               "detects the *presence* of hidden data, not its content.")

    check_file = st.file_uploader("Upload an image to analyze", type=["png", "bmp", "jpg", "jpeg"], key="det_upload")

    if check_file:
        check_image = Image.open(check_file)
        st.image(check_image, caption="Image under analysis", width=300)

        if st.button("Run Steganalysis", type="primary"):
            result = chi_square_steganalysis(check_image)
            st.metric("Chi-square score", result["chi_square_score"])
            if result["likely_contains_hidden_data"]:
                st.warning("⚠️ This image likely contains LSB-embedded hidden data.")
            else:
                st.success("✅ No strong indication of LSB steganography.")
            st.caption(result["note"])

st.divider()
st.caption(
    "How it works: your message is AES-256-GCM encrypted using a password-derived key (PBKDF2), "
    "then the encrypted bytes are hidden across the least-significant bits of the image's pixels — "
    "changes too small for the human eye to notice."
)
