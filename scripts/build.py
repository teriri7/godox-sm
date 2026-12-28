"""Build SiFeng (flash-sweep) firmware images for X3Pro-C, X3Pro-S, and X3Pro-N.

Pure Python standard library; zero external dependencies. Safe for local builds and GitHub Actions CI.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = 0x08020000
SECONDARY_OFFSET = 0x1D4000
SECONDARY_BASE = 0x08002000
SOURCE_FILES = ("flash_sweep.thumb", "sm_mode_ui.thumb", "fast_scan.thumb")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temporary = Path(temp.name)
        temp.write(data)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def check_vectors(image: bytes) -> dict:
    vectors = {}
    regions = (
        ("main", 0, SECONDARY_OFFSET, BASE, 0x270),
        ("secondary", SECONDARY_OFFSET, len(image), SECONDARY_BASE, 0xB8),
    )
    for name, start, end, base_addr, table_size in regions:
        size = end - start
        stack, reset = struct.unpack_from("<II", image, start)
        target = reset & ~1
        if stack % 8 or not 0x20000000 <= stack < 0x20300000:
            raise ValueError(f"{name}: invalid initial stack 0x{stack:08X}")
        if not (reset & 1) or not base_addr + table_size <= target < base_addr + size:
            raise ValueError(f"{name}: invalid Thumb reset vector 0x{reset:08X}")
        for offset in range(8, table_size, 4):
            (vector,) = struct.unpack_from("<I", image, start + offset)
            target = vector & ~1
            if vector and (not (vector & 1) or not base_addr + table_size <= target < base_addr + size):
                raise ValueError(f"{name}: invalid Thumb vector {offset // 4} at 0x{vector:08X}")
        vectors[name] = {"initial_stack": f"0x{stack:08X}", "reset_vector": f"0x{reset:08X}"}
    return vectors


def apply_overlay(target_dir: Path, cfg: dict):
    original = (target_dir / "reference" / cfg["reference_bin"]).read_bytes()
    orig_sha = sha256(original)
    if orig_sha != cfg["reference_sha256"] or len(original) != cfg["reference_size"]:
        raise ValueError(f"{cfg['target']}: reference BIN mismatch")

    source = b"\n".join(
        (target_dir / "src" / name).read_bytes().replace(b"\r\n", b"\n") for name in SOURCE_FILES
    )
    manifest = json.loads((target_dir / "src" / "flash_sweep.json").read_text(encoding="utf-8"))
    if manifest["reference_sha256"] != orig_sha:
        raise ValueError(f"{cfg['target']}: manifest reference_sha256 mismatch")
    if sha256(source) != manifest["source_sha256"]:
        raise ValueError(f"{cfg['target']}: Thumb source changed; run scripts/assemble.py first")

    image = bytearray(original)
    previous_end = 0x270
    sites = []
    for site in manifest["overlay"]:
        address = site["address"]
        start = address - BASE
        old, new = bytes.fromhex(site["old"]), bytes.fromhex(site["new"])
        end = start + len(old)
        if not old or len(old) != len(new) or not previous_end <= start < end <= SECONDARY_OFFSET:
            raise ValueError(f"{cfg['target']}: invalid overlay range at 0x{address:08X}")
        if original[start:end] != old:
            raise ValueError(f"{cfg['target']}: unexpected original bytes at 0x{address:08X}")
        image[start:end] = new
        previous_end = end
        sites.append({"address": f"0x{address:08X}", "length": len(old)})

    if "baseline_bin" in cfg:
        baseline = (target_dir / "baseline" / cfg["baseline_bin"]).read_bytes()
        if sha256(baseline) != cfg["baseline_sha256"]:
            raise ValueError(f"{cfg['target']}: baseline BIN mismatch")
        ui_begin, ui_end = (int(x, 0) for x in cfg["ui_preserved"])
        if image[ui_begin - BASE : ui_end - BASE] != baseline[ui_begin - BASE : ui_end - BASE]:
            raise ValueError(f"{cfg['target']}: archived UI region mismatch")

    return original, bytes(image), sites, manifest


def build_target(target_name: str, output_dir: Path, package_zip: bool) -> dict:
    tdir = REPO_ROOT / "targets" / target_name
    cfg = json.loads((tdir / "target.json").read_text(encoding="utf-8"))
    original, image, sites, manifest = apply_overlay(tdir, cfg)
    vectors = check_vectors(image)
    digest = sha256(image)

    bin_path = output_dir / f"{target_name}.bin"
    json_path = output_dir / f"{target_name}.json"
    write_atomic(bin_path, image)

    report = {
        "target": target_name,
        "mount": cfg["mount"],
        "base_version": cfg["version"],
        "image": bin_path.name,
        "size": len(image),
        "sha256": digest,
        "original_image": cfg["reference_bin"],
        "original_sha256": cfg["reference_sha256"],
        "changed_bytes": sum(a != b for a, b in zip(original, image)),
        "vectors": vectors,
        "overlay": sites,
        "format": "raw application image; not an updater package",
    }
    if "baseline_sha256" in manifest:
        report["baseline_sha256"] = manifest["baseline_sha256"]
        report["ui_preserved"] = manifest["ui_preserved"]
    write_atomic(json_path, (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    if package_zip:
        zip_path = output_dir / f"{target_name}_{cfg['version']}_sifeng_{digest[:12]}.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(bin_path, arcname=f"{target_name}.bin")
            zf.write(json_path, arcname=f"{target_name}.json")
            zf.write(REPO_ROOT / "README.md", arcname="README.md")
        report["zip"] = zip_path.name

    print(f"[{target_name}] {bin_path} | {cfg['mount']} {cfg['version']} | SHA-256: {digest} | Changed: {report['changed_bytes']} B")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="all", help="x3pro-c, x3pro-s, x3pro-n, or all")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "dist")
    parser.add_argument("--zip", action="store_true", help="Also create per-target release ZIP archives")
    args = parser.parse_args()

    try:
        available = ["x3pro-c", "x3pro-s", "x3pro-n"]
        targets = available if args.target == "all" else [args.target]
        reports = [build_target(t, args.output_dir, args.zip) for t in targets]
        manifest_path = args.output_dir / "SHA256SUMS.txt"
        lines = [f"{r['sha256']}  {r['image']}\n" for r in reports]
        write_atomic(manifest_path, "".join(lines).encode("utf-8"))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Build failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
