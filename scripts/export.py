# Nightly export: fingerprints each file so the warehouse can skip duplicates.
import hashlib
import sys

def fingerprint(path):
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()

if __name__ == "__main__":
    for p in sys.argv[1:]:
        print(p, fingerprint(p))
