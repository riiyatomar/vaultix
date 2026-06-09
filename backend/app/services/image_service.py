"""
Vaultix — Image Service
Converts images into a single-page password-protected PDF so that
the decrypted output still requires the user's password to view.
Uses PyMuPDF (fitz) to embed the image in a PDF, then pikepdf
to apply password protection with restricted permissions.
"""

import io
import os

import fitz  # PyMuPDF
import pikepdf


def protect_image(image_bytes: bytes, original_filename: str, password: str) -> bytes:
    """
    Convert *image_bytes* into a single-page, password-protected PDF.

    1. Create a PDF page sized to match the image dimensions.
    2. Embed the image on the page.
    3. Apply pikepdf password protection (same settings as PDFs).

    Returns the protected PDF bytes.
    """
    # ── Step 1: Build a PDF with the image using PyMuPDF ────────────────
    doc = fitz.open()

    # Determine image dimensions
    img = fitz.open(stream=image_bytes, filetype="png")  # auto-detects format
    page_rect = img[0].rect  # use first page dimensions
    img.close()

    page = doc.new_page(width=page_rect.width, height=page_rect.height)
    page.insert_image(page.rect, stream=image_bytes)

    # Save raw (unprotected) PDF to memory
    raw_pdf_bytes = doc.tobytes(deflate=True)
    doc.close()

    # ── Step 2: Apply password protection via pikepdf ───────────────────
    owner_password = os.urandom(32).hex()

    src = pikepdf.open(io.BytesIO(raw_pdf_bytes))
    output = io.BytesIO()

    permissions = pikepdf.Permissions(
        extract=False,
        modify_annotation=False,
        modify_assembly=False,
        modify_form=False,
        modify_other=False,
        print_lowres=False,
        print_highres=False,
    )

    src.save(
        output,
        encryption=pikepdf.Encryption(
            user=password,
            owner=owner_password,
            R=6,            # AES-256 encryption (PDF 2.0)
            allow=permissions,
        ),
    )
    src.close()

    return output.getvalue()
