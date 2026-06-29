"""Entropy analysis - high entropy often indicates packed, encrypted,
or compressed content, which is a common malware obfuscation technique."""
import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Returns entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def entropy_verdict(entropy: float) -> str:
    if entropy >= 7.5:
        return "very high (likely packed/encrypted/compressed)"
    elif entropy >= 6.5:
        return "high"
    elif entropy >= 4.0:
        return "normal"
    else:
        return "low (repetitive/structured data)"


def file_entropy(filepath, sample_size=2_000_000):
    """Compute entropy on the file. For large files, sample to keep it fast."""
    with open(filepath, "rb") as f:
        data = f.read(sample_size)
    return shannon_entropy(data)
