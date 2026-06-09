"""
Vaultix — PDF Service
Applies pikepdf password protection with restricted permissions,
then returns the protected bytes for subsequent AES encryption.
"""

import io
import os
import pikepdf


def protect_pdf(pdf_bytes: bytes, user_password: str) -> bytes:
    """
    Apply PDF-level password protection to *pdf_bytes*.

    • user_password  → required to open the PDF
    • owner_password → system-generated, controls permissions

    Permissions denied: printing, copying, editing, annotations.
    """
    owner_password = os.urandom(32).hex()  # random owner password

    src = pikepdf.open(io.BytesIO(pdf_bytes))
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
            user=user_password,
            owner=owner_password,
            R=6,            # AES-256 encryption (PDF 2.0)
            allow=permissions,
        ),
    )
    src.close()
    return output.getvalue()
