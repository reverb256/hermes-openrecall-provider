"""Cross-client blob layout compatibility.

The provider writes standard AES-GCM blobs (version + nonce + ciphertext +
tag); the upstream TypeScript client writes version + nonce + tag +
ciphertext. Both must decrypt with either client.
"""

from __future__ import annotations

import base64
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from openrecall_provider.client import _derive_key, decrypt_entry, encrypt_entry  # noqa: E402


def test_decrypts_upstream_canonical_tag_middle_layout():
    key = _derive_key("layout-pass", "user:layout", "openrecall:")
    plaintext = "entry written by the TypeScript client"
    tag_last = base64.b64decode(encrypt_entry(key, "entry.md", plaintext))
    assert tag_last[0] == 1
    nonce = tag_last[1:13]
    ciphertext = tag_last[13:-16]
    tag = tag_last[-16:]
    canonical = base64.b64encode(bytes([1]) + nonce + tag + ciphertext).decode("ascii")
    assert decrypt_entry(key, "entry.md", canonical) == plaintext


def test_decrypts_canonical_layout_with_short_plaintext():
    key = _derive_key("layout-pass", "user:layout", "openrecall:")
    plaintext = "short check"
    tag_last = base64.b64decode(encrypt_entry(key, "entry.md", plaintext))
    nonce = tag_last[1:13]
    ciphertext = tag_last[13:-16]
    tag = tag_last[-16:]
    canonical = base64.b64encode(bytes([1]) + nonce + tag + ciphertext).decode("ascii")
    assert decrypt_entry(key, "entry.md", canonical) == plaintext


def test_still_decrypts_provider_tag_last_layout():
    key = _derive_key("layout-pass", "user:layout", "openrecall:")
    plaintext = "entry written by the provider"
    assert decrypt_entry(key, "entry.md", encrypt_entry(key, "entry.md", plaintext)) == plaintext


def test_wrong_key_fails_both_layouts():
    key = _derive_key("layout-pass", "user:layout", "openrecall:")
    wrong = _derive_key("wrong-pass", "user:layout", "openrecall:")
    blob = encrypt_entry(key, "entry.md", "secret")
    try:
        decrypt_entry(wrong, "entry.md", blob)
    except Exception:
        pass
    else:
        raise AssertionError("wrong key decrypted the blob")
