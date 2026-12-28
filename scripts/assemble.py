"""Assemble a target's Thumb overlay sources into targets/<target>/src/flash_sweep.json using Ghidra."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = 0x08020000
MAIN_END = 0x081F4000
SYMBOL = re.compile(r"@([A-Za-z_]\w*)(?:\+(\d+))?")
SOURCE_FILES = ("flash_sweep.thumb", "sm_mode_ui.thumb", "fast_scan.thumb")


def plan(src, original):
    symbols, records, instructions = {}, [], {}
    address = None
    for number, line in enumerate(src.splitlines(), 1):
        line = line.split(";", 1)[0].strip()
        if not line:
            continue
        if line.endswith(":"):
            symbols[line[:-1]] = address
            continue
        op, arg = line.split(maxsplit=1)
        if op == ".equ":
            key, value = arg.split()
            symbols[key] = int(value, 0)
            continue
        if op == ".org":
            address = int(arg, 0)
            continue
        if op == ".align":
            width = -address % int(arg, 0)
        elif op == ".word":
            width = 4
        elif op == ".words":
            arg, count = arg.split()
            width = 4 * int(count, 0)
        elif op == ".copy":
            where, count = (int(x, 0) for x in arg.split())
            width = count
            arg = original[where - BASE : where - BASE + count]
            if len(arg) != count:
                raise ValueError("Copy beyond original image")
        elif op == ".hex":
            arg = bytes.fromhex(arg)
            width = len(arg)
        elif op == ".asciz":
            arg = ast.literal_eval(arg).encode("utf-8") + b"\0"
            width = len(arg)
        elif op in ("2", "4"):
            width = int(op)
            if address % 2:
                raise ValueError(f"Unaligned instruction at line {number}")
            if arg.startswith("addr "):
                if width != 4:
                    raise ValueError(f"Expected 4 byte MOVW/MOVT at line {number}")
                width = 8
        else:
            raise ValueError(f"Unknown operation at line {number}")
        records.append((address, width, op, arg))
        address += width

    def substitute(s):
        return SYMBOL.sub(lambda m: hex(symbols[m[1]] + int(m[2] or 0)), s)

    data = {}
    for address, width, op, arg in records:
        if op in ("2", "4"):
            if arg.startswith("stmdb sp!,{"):
                regs = arg.removeprefix("stmdb sp!,{").removesuffix("}").split(",")
                bits = [14 if r == "lr" else int(r.removeprefix("r")) for r in regs]
                if width != 4 or len(set(bits)) != len(bits) or not all(0 <= r <= 12 or r == 14 for r in bits):
                    raise ValueError("Invalid STMDB register list")
                data[address] = struct.pack("<HH", 0xE92D, sum(1 << r for r in bits))
                continue
            if width == 8:
                reg, imm = substitute(arg[5:]).split(",")
                imm = int(imm, 0)
                instructions[address] = (4, f"movw {reg},#{imm & 0xffff:#x}")
                instructions[address + 4] = (4, f"movt {reg},#{imm >> 16:#x}")
            else:
                instructions[address] = (width, re.sub(r"\[(r\d+)\]", r"[\1,#0x0]", substitute(arg)))
            continue
        if op == ".align":
            data[address] = bytes(width)
        elif op in (".word", ".words"):
            data[address] = struct.pack("<I", int(substitute(arg), 0)) * (width // 4)
        else:
            data[address] = arg
    return symbols, instructions, data


def assemble(ghidra, jdk, project, project_name, program_name, folder, instructions):
    folder.mkdir(parents=True, exist_ok=True)
    java = jdk / "bin" / "java.exe"
    if not java.is_file():
        java = jdk / "bin" / "java"
    vmargs = subprocess.run(
        [str(java), "-cp", str(ghidra / "support" / "LaunchSupport.jar"), "LaunchSupport", str(ghidra), "-vmargs"],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    req, res = folder / "thumb-in.tsv", folder / "thumb-out.tsv"
    req.write_text("".join(f"{a:08x}\t{n}\t{x}\n" for a, (n, x) in instructions.items()), encoding="utf-8")
    res.unlink(missing_ok=True)
    command = [
        str(java), *vmargs, "-Xmx1G",
        f"-Dapplication.settingsdir={folder / 'settings'}",
        f"-Dapplication.cachedir={folder / 'cache'}",
        f"-Dapplication.tempdir={folder / 'temp'}",
        "-cp", str(ghidra / "Ghidra" / "Framework" / "Utility" / "lib" / "Utility.jar"),
        "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless",
        str(project), project_name, "-process", program_name,
        "-readOnly", "-noanalysis", "-scriptPath", str(REPO_ROOT / "scripts"),
        "-postScript", "AssembleThumb.java", str(req), str(res),
        "-log", str(folder / "ghidra.log"),
    ]
    with (folder / "console.log").open("wb") as log:
        subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=180)
    if not res.is_file():
        raise ValueError(f"Ghidra assembly failed: {folder / 'console.log'}")
    result = {int(a, 16): bytes.fromhex(b) for a, b in (line.split("\t") for line in res.read_text().splitlines())}
    if result.keys() != instructions.keys() or any(len(result[a]) != n for a, (n, _) in instructions.items()):
        raise ValueError("Incomplete assembly result")
    return result


def assemble_target(target_name, args):
    tdir = REPO_ROOT / "targets" / target_name
    cfg = json.loads((tdir / "target.json").read_text(encoding="utf-8"))
    original = (tdir / "reference" / cfg["reference_bin"]).read_bytes()
    if hashlib.sha256(original).hexdigest() != cfg["reference_sha256"]:
        raise ValueError(f"{target_name}: reference BIN SHA-256 mismatch")

    cave = int(cfg["cave_start"], 0)
    expected_hooks = {int(k, 0): v.lower() for k, v in cfg["expected_hooks"].items()}

    source = b"\n".join(
        (tdir / "src" / name).read_bytes().replace(b"\r\n", b"\n") for name in SOURCE_FILES
    )
    symbols, instructions, data = plan(source.decode("utf-8-sig"), original)
    data.update(
        assemble(
            args.ghidra.resolve(),
            args.jdk.resolve(),
            args.project.resolve(),
            args.project_name,
            args.program_name,
            args.scratch.resolve() / target_name,
            instructions,
        )
    )

    sites = []
    cursor = start = cave
    payload = bytearray()
    blocks = []
    for address, encoded in sorted(data.items()):
        if address < cave:
            if address not in expected_hooks:
                raise ValueError(f"{target_name}: unexpected hook address 0x{address:08X}")
            original_bytes = expected_hooks[address]
            if len(encoded) * 2 != len(original_bytes) or original[address - BASE : address - BASE + len(encoded)].hex() != original_bytes:
                raise ValueError(
                    f"{target_name}: original hook bytes differ at 0x{address:08X}: "
                    f"got {original[address - BASE : address - BASE + len(encoded)].hex()}, expected {original_bytes}"
                )
            sites.append(dict(address=address, old=original_bytes, new=encoded.hex()))
        elif encoded:
            if address < cursor:
                raise ValueError(f"{target_name}: overlapping patch at 0x{address:08X}")
            if address > cursor:
                if payload:
                    blocks.append((start, bytes(payload)))
                    payload.clear()
                start = cursor = address
            payload.extend(encoded)
            cursor += len(encoded)
    if {site["address"] for site in sites} != expected_hooks.keys():
        missing = expected_hooks.keys() - {site["address"] for site in sites}
        raise ValueError(f"{target_name}: missing hooks {[hex(x) for x in sorted(missing)]}")
    if payload:
        blocks.append((start, bytes(payload)))

    for address, encoded in blocks:
        end = address + len(encoded)
        if end > MAIN_END or original[address - BASE : end - BASE] != b"\xff" * len(encoded):
            raise ValueError(f"{target_name}: overlay 0x{address:08X}..0x{end:08X} extends outside unused flash")
        sites.append(dict(address=address, old="ff" * len(encoded), new=encoded.hex()))

    manifest = dict(
        target=target_name,
        mount=cfg["mount"],
        version=cfg["version"],
        reference_sha256=cfg["reference_sha256"],
        source_sha256=hashlib.sha256(source).hexdigest(),
        symbols=symbols,
        overlay=sites,
    )

    if "baseline_bin" in cfg:
        baseline = (tdir / "baseline" / cfg["baseline_bin"]).read_bytes()
        if hashlib.sha256(baseline).hexdigest() != cfg["baseline_sha256"]:
            raise ValueError(f"{target_name}: baseline BIN SHA-256 mismatch")
        ui_begin, ui_end = (int(x, 0) for x in cfg["ui_preserved"])
        rebuilt = bytearray(original)
        for site in sites:
            off = site["address"] - BASE
            rebuilt[off : off + len(bytes.fromhex(site["new"]))] = bytes.fromhex(site["new"])
        if rebuilt[ui_begin - BASE : ui_end - BASE] != baseline[ui_begin - BASE : ui_end - BASE]:
            raise ValueError(f"{target_name}: archived UI block changed")
        manifest["baseline_sha256"] = cfg["baseline_sha256"]
        manifest["ui_preserved"] = [ui_begin, ui_end]

    (tdir / "src" / "flash_sweep.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[{target_name}] Assembled {sum(len(d) for _, d in blocks)} payload bytes across {len(sites)} sites.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", default="all", help="x3pro-c, x3pro-s, x3pro-n, or all")
    p.add_argument("--ghidra", type=Path, required=True)
    p.add_argument("--jdk", type=Path, required=True)
    p.add_argument("--project", type=Path, required=True)
    p.add_argument("--project-name", default="X3ProC_V1_22")
    p.add_argument("--program-name", default="X3pro_C_v1.22_app.bin")
    p.add_argument("--scratch", type=Path, required=True)
    args = p.parse_args()
    targets = sorted(d.name for d in (REPO_ROOT / "targets").iterdir() if d.is_dir()) if args.target == "all" else [args.target]
    for name in targets:
        assemble_target(name, args)


if __name__ == "__main__":
    main()
