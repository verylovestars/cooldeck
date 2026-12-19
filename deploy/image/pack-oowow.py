#!/usr/bin/env python3
"""Pack a raw image as .oowow.img.xz with the Khadas metadata stream Armbian appends.

Usage: pack-oowow.py REFERENCE.oowow.img.xz IMAGE.img OUTPUT.oowow.img.xz
The reference supplies the descriptive fields; names and sizes are recalculated.
"""
import lzma
from pathlib import Path
import re
import subprocess
import sys

TRAILER = 4096


def main():
    reference, image, output = map(Path, sys.argv[1:4])
    with open(reference, "rb") as source:
        source.seek(-TRAILER, 2)
        # One stream only: lzma.decompress rejects the zero padding after it.
        meta = lzma.LZMADecompressor().decompress(source.read()).decode()
    if not meta.startswith("##META_FILE##\n"):
        raise SystemExit("reference has no oowow metadata")
    if not output.name.endswith(".oowow.img.xz"):
        raise SystemExit("output must end in .oowow.img.xz")
    with open(output, "xb") as target:
        subprocess.run(["xz", "-T0", "-6", "-c", str(image)], stdout=target, check=True)
    packed = output.stat().st_size
    values = {"FILE": output.name, "UNPACKED_SIZE": image.stat().st_size,
              "PACKED_SIZE": packed, "FILE_SIZE": packed + TRAILER,
              "label": "Armbian CoolDeck", "image": output.name.removesuffix(".xz")}
    for key, value in values.items():
        meta, count = re.subn(rf"(?m)^{key}: .*$", lambda _: f"{key}: {value}", meta)
        if count != 1:
            raise SystemExit(f"unexpected metadata field: {key}")
    stream = lzma.compress(meta.encode(), check=lzma.CHECK_CRC64)
    if len(stream) > TRAILER:
        raise SystemExit("metadata too large")
    with open(output, "ab") as target:
        target.write(stream.ljust(TRAILER, b"\0"))
    print(meta)


if __name__ == "__main__":
    main()
