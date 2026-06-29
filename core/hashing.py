"""Hashing utilities for file identification."""
import hashlib


def compute_hashes(filepath):
    """Compute MD5, SHA1, SHA256 of a file. Useful for cross-referencing
    against threat intel feeds (e.g. VirusTotal) by hash, without uploading
    the file itself."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }
