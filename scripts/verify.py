"""ARM Thumb emulation verifier (Unicorn) for X3Pro-C, X3Pro-S, and X3Pro-N SiFeng firmware."""
import argparse
from collections import deque
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import build as fw_build

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_PRIMASK,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_SP,
    UC_ARM_REG_XPSR,
)

BASE = 0x08020000
VIEW = 0x20208000
PRESENTER = 0x20218000
RETURN = 0x08010000
FAKE = 0x08011000
EVENT = 0x2021A000
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def h(val: str) -> int:
    return int(val, 0)


class Machine:
    def __init__(self, image: bytes, cfg: dict, symbols: dict, original_channel=5, original_id=72, language=0):
        self.image = image
        self.cfg = cfg
        self.v = {k: (h(v) if isinstance(v, str) else v) for k, v in cfg["verify"].items()}
        self.syms = symbols
        self.state = symbols["STATE"]
        self.cache = symbols["RF_CACHE"]
        self.packet = symbols["RF_PACKET"]

        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.mem_map(0x08000000, 0x200000)
        self.uc.mem_write(BASE, image)
        self.uc.mem_map(0x20000000, 0x400000)

        boot_ptrs = [h(p) for p in cfg["verify"]["boot_copy_literals"]]
        initial_from, initial_start, initial_end = (
            struct.unpack_from("<I", image, pointer - BASE)[0] for pointer in boot_ptrs
        )
        self.uc.mem_write(initial_start, image[initial_from - BASE : initial_from - BASE + initial_end - initial_start])
        self.uc.reg_write(UC_ARM_REG_SP, 0x2026F000)
        self.uc.reg_write(UC_ARM_REG_XPSR, 0x01000000)

        self.now = 0
        self.original_channel = self.channel = original_channel
        self.original_id = self.radio_id = original_id
        self.language = language
        self.frames = []
        self.frequency_changes = self.id_changes = self.native_manager_calls = 0
        self.invalidations = self.queue_dispatches = self.native_sends = self.calls = 0
        self.keep_awake_calls = [0, 0, 0]
        self.recent = deque(maxlen=20)
        self.done = False
        self.cancel_at_mask = False
        self.legacy_probe = False
        self.rf_register_writes = []

        self.write(self.cache + 8, original_id)
        self.write(self.cache + 9, original_channel)
        self.write(self.cache + 10, 2)
        self.write(self.packet, 0x44332211, 4)
        self.write(self.state + 9, language)
        self.write(PRESENTER, PRESENTER + 0x100, 4)
        for offset in range(0, 0x180, 4):
            self.write(PRESENTER + 0x100 + offset, FAKE + 1, 4)
        hal = 0x2021B000
        self.write(self.read(self.v["hal_ptr_literal"], 4), hal, 4)
        self.write(hal, PRESENTER + 0x100, 4)
        self.write(hal + 8, PRESENTER, 4)
        self.write(self.read(self.v["disp_w_literal"], 4), 640, 2)
        self.write(self.read(self.v["disp_h_literal"], 4), 480, 2)
        self.uc.hook_add(UC_HOOK_CODE, self.step)

    def read(self, address, width=1):
        return int.from_bytes(self.uc.mem_read(address, width), "little")

    def write(self, address, value, width=1):
        self.uc.mem_write(address, int(value).to_bytes(width, "little"))

    def ret(self, value=None):
        if value is not None:
            self.uc.reg_write(UC_ARM_REG_R0, value)
        self.uc.reg_write(UC_ARM_REG_PC, self.uc.reg_read(UC_ARM_REG_LR))

    def step(self, uc, address, size, _):
        v = self.v
        self.recent.append(address)
        self.calls += 1
        if self.cancel_at_mask and size == 2 and bytes(uc.mem_read(address, 2)) == b"\x72\xb6":
            self.write(self.state + 1, 0)
            self.cancel_at_mask = False
        if address == v["diag_boot_abort"]:
            raise AssertionError(f"Native runtime needs boot init. LR={uc.reg_read(UC_ARM_REG_LR):#x}, trace {[hex(a) for a in self.recent]}")
        if address == v["diag_assert"]:
            values = [uc.reg_read(reg) for reg in R]
            raise AssertionError(f"Native assert LR={uc.reg_read(UC_ARM_REG_LR):#x}, args={values}")
        if address == RETURN:
            self.done = True
            uc.emu_stop()
        elif address == FAKE:
            key = uc.reg_read(UC_ARM_REG_R1)
            self.ret(self.language if key == 3 else 0)
        elif address == v["get_tick_ms"]:
            self.ret(self.now)
        elif address == v["reset_backlight"]:
            self.keep_awake_calls[0] += 1
            self.ret()
        elif address == v["reset_autooff"]:
            self.keep_awake_calls[1] += 1
            self.ret()
        elif address == v["reset_auto_poweroff"]:
            self.keep_awake_calls[2] += 1
            self.ret()
        elif address == v["rf_manager"]:
            assert not self.read(self.state)
            self.native_manager_calls += 1
            self.ret()
        elif address == v["rf_set_frequency"]:
            assert uc.reg_read(UC_ARM_REG_PRIMASK)
            self.channel = uc.reg_read(UC_ARM_REG_R0)
            assert 0 <= self.channel < 32
            self.frequency_changes += 1
            self.ret()
        elif address == v["rf_set_sync_word_from_id"]:
            assert uc.reg_read(UC_ARM_REG_PRIMASK)
            self.radio_id = uc.reg_read(UC_ARM_REG_R0)
            assert 0 <= self.radio_id < 100
            self.id_changes += 1
            self.ret()
        elif address == v["rf_pre_tx"]:
            assert not self.read(self.cache)
            self.write(self.cache + 3, 1)
            self.ret()
        elif address in (v["rf_fifo4"] + 6, v["rf_fifo2"] + 6):
            width = 4 if address == v["rf_fifo4"] + 6 else 2
            if self.read(self.state):
                assert uc.reg_read(UC_ARM_REG_PRIMASK) and self.read(self.state + 20) == 1
                self.frames.append((self.channel, self.radio_id, bytes(uc.mem_read(self.packet, width))))
            else:
                self.native_sends += 1
            self.write(self.cache + 3, 0)
            sp = uc.reg_read(UC_ARM_REG_SP)
            uc.reg_write(UC_ARM_REG_R4, self.read(sp, 4))
            target = self.read(sp + 4, 4)
            uc.reg_write(UC_ARM_REG_SP, sp + 8)
            uc.reg_write(UC_ARM_REG_PC, target)
        elif address == v["rf_queue_tick"] + 4:
            assert not self.read(self.state)
            self.queue_dispatches += 1
            self.ret()
        elif address == v["delay_us"]:
            assert self.legacy_probe or uc.reg_read(UC_ARM_REG_R0) == 100
            self.ret()
        elif address == v["rf_strobe"]:
            assert self.legacy_probe or uc.reg_read(UC_ARM_REG_R0) == 0x36
            self.ret()
        elif self.legacy_probe and address == v["gpio_write_pins"]:
            self.ret()
        elif self.legacy_probe and address == v["rf_write"]:
            key, buffer, count = (uc.reg_read(reg) for reg in R[:3])
            self.rf_register_writes.append((key, bytes(uc.mem_read(buffer, count))))
            self.ret()
        elif address == v["drawable_invalidate"]:
            self.invalidations += 1
            self.ret()
        elif address == v["get_presenter_stub"]:
            self.ret(PRESENTER)
        elif address in (v["settings_dtor1"], v["settings_dtor2"]):
            self.ret()

    def run(self, address, *arguments, budget=2_000_000):
        for register, value in zip(R, arguments):
            self.uc.reg_write(register, value)
        self.done = False
        saved_sp = self.uc.reg_read(UC_ARM_REG_SP)
        self.uc.reg_write(UC_ARM_REG_LR, RETURN + 1)
        try:
            self.uc.emu_start(address | 1, RETURN + 2, count=budget)
        except Exception as error:
            raise AssertionError(
                f"ARM fault at {self.uc.reg_read(UC_ARM_REG_PC):#x}, trace {[hex(a) for a in self.recent]}"
            ) from error
        assert self.done, f"Instruction budget exceeded at {self.uc.reg_read(UC_ARM_REG_PC):#x}"
        assert self.uc.reg_read(UC_ARM_REG_SP) == saved_sp

    def tick(self):
        counter = self.read(self.syms["RF_DISABLED"])
        native_lock = self.read(self.syms["RF_LOCK"])
        self.run(self.v["rf_countdown"])
        self.run(self.syms["rf_tick_hook"], 2, self.original_channel, self.original_id)
        assert self.read(self.syms["RF_DISABLED"]) == max(counter - 1, 0)
        assert self.read(self.syms["RF_LOCK"]) == native_lock
        assert self.read(self.state + 20) == 0
        assert self.read(self.packet, 4) == 0x44332211
        if not self.read(self.state):
            assert (self.channel, self.radio_id) == (self.original_channel, self.original_id)

    def deadline(self):
        self.now = self.read(self.state + 4, 4)


def expected_pair(channel, wireless_id):
    return [(channel, wireless_id, bytes((0xA9, group, command, value)))
            for group in range(16) for command, value in ((0xB1, 1), (0xBC, 0))] + [
                (channel, wireless_id, b"\xd5\x19")] * 2


def children(machine: Machine, parent: int):
    result = []
    child = machine.read(parent + 0x28, 4)
    while child:
        assert child not in result
        assert machine.read(child + 0x14, 4) == parent
        result.append(child)
        child = machine.read(child + 0x18, 4)
    return result


def verify_target(target_name: str, dist_dir: Path | None):
    tdir = REPO_ROOT / "targets" / target_name
    cfg = json.loads((tdir / "target.json").read_text(encoding="utf-8"))
    _, expected_image, _, manifest = fw_build.apply_overlay(tdir, cfg)
    syms = manifest["symbols"]
    if dist_dir is not None:
        built = (dist_dir / f"{target_name}.bin").read_bytes()
        assert built == expected_image, f"{target_name}: dist binary differs from rebuilt overlay"
    image = expected_image
    v = {k: (h(val) if isinstance(val, str) else val) for k, val in cfg["verify"].items()}
    bomb_id = v["orig_bitmap_count"]
    zh_id, en_id, new_bm_cnt = bomb_id + 1, bomb_id + 2, bomb_id + 3

    def setup_settings(m: Machine):
        m.run(v["register_bitmap_db"], 0)
        m.run(v["settings_ctor"], VIEW)
        m.write(VIEW + 0x3C, PRESENTER, 4)
        m.write(syms["CURRENT"], VIEW, 4)
        m.run(syms["settings_setup"], VIEW)
        row = syms["MENU_ROW"]
        assert row in children(m, VIEW + 0x98)
        members = children(m, row)
        assert row + 0x160 in members and len(members) == 9
        assert m.read(row + 0x160 + 0x26, 2) == bomb_id
        m.run(v["bitmap_db_get"])
        assert m.uc.reg_read(UC_ARM_REG_R0) == syms["sm_bitmap_database"]
        m.run(v["bitmap_db_cnt"])
        assert m.uc.reg_read(UC_ARM_REG_R0) == new_bm_cnt
        entry = syms["sm_bitmap_database"] + bomb_id * 20
        assert m.read(entry, 4) == syms["sm_bomb_pixels"]

    def click_entry(m: Machine):
        m.write(EVENT + 4, 0)
        m.write(EVENT + 6, 20, 2)
        m.write(EVENT + 8, 300, 2)
        m.run(v["settings_click"], VIEW, EVENT)
        m.run(syms["menu_click"], syms["MENU_ROW"], EVENT)
        assert m.read(VIEW + 0x57B7) == 8
        m.write(EVENT + 4, 1)
        before = m.invalidations
        m.run(v["settings_click"], VIEW, EVENT)
        assert m.read(syms["STATE"] + 1) == 1 and m.invalidations > before
        overlay = syms["SM_OVERLAY"]
        root_kids = children(m, VIEW + 4)
        line_bar = VIEW + 0x37EC
        assert overlay in root_kids and line_bar in root_kids
        assert root_kids.index(overlay) < root_kids.index(line_bar)
        assert m.read(line_bar + 4, 2) == 5 and m.read(line_bar + 6, 2) == 0xCD
        assert m.read(line_bar + 8, 2) == 17 and m.read(line_bar + 10, 2) == 130
        assert m.read(line_bar + 0x25, 1) == 1
        assert children(m, overlay) == [overlay + 44, overlay + 88]
        assert m.read(overlay + 88 + 0x26, 2) == (zh_id if m.language == 0 else en_id)

    def swipe_exit(m: Machine):
        m.write(EVENT + 4, 0)
        m.write(EVENT + 6, 20, 2)
        m.write(EVENT + 8, 300, 2)
        m.run(syms["sm_click"], VIEW, EVENT)
        m.write(EVENT + 10, 241, 2)
        m.write(EVENT + 12, 300, 2)
        m.run(syms["sm_drag"], VIEW, EVENT)
        assert not m.read(syms["STATE"]) and not m.read(syms["STATE"] + 1)
        assert m.read(syms["SM_OVERLAY"] + 0x14, 4) == 0
        root_kids = children(m, VIEW + 4)
        assert syms["SM_OVERLAY"] not in root_kids
        assert root_kids[root_kids.index(VIEW + 0x98) + 1] == VIEW + 0x37EC
        assert m.read(VIEW, 4) == v["settings_vtable"]
        assert (m.channel, m.radio_id) == (m.original_channel, m.original_id)

    # 1. GUI verification (ZH & EN, 30 enter/exit cycles + teardown + completion)
    for language in (0, 1):
        m = Machine(image, cfg, syms, language=language)
        setup_settings(m)
        for _ in range(30):
            click_entry(m)
            m.deadline()
            m.tick()
            swipe_exit(m)
        for entry in ("sm_leave", "sm_destroy", "sm_delete"):
            click_entry(m)
            m.deadline()
            m.tick()
            m.run(syms[entry], VIEW)
            assert not m.read(syms["STATE"]) and not m.read(syms["STATE"] + 1)
            assert m.read(syms["SM_OVERLAY"] + 0x14, 4) == 0
        click_entry(m)
        m.keep_awake_calls = [0, 0, 0]
        m.write(syms["STATE"] + 2, 31)
        m.write(syms["STATE"] + 8, 99)
        for _ in range(5):
            m.deadline()
            m.tick()
        assert m.read(syms["STATE"] + 1) == 1 and m.read(syms["STATE"]) == 1
        assert (m.read(syms["STATE"] + 2), m.read(syms["STATE"] + 8), m.read(syms["STATE"] + 3)) == (0, 0, 0)
        assert all(c >= 5 for c in m.keep_awake_calls)
        m.run(syms["sm_tick"], VIEW)
        assert m.read(syms["STATE"] + 1) == 1
        assert m.read(syms["SM_OVERLAY"] + 0x14, 4) == VIEW + 4
        swipe_exit(m)
    print(f"[{target_name}] GUI (ZH/EN), left-edge swipe bar z-order, 30 cycles, continuous wrap, keep-awake & swipe-exit PASSED.")

    # 2. RF interference & concurrency verification
    for entry in (v["rf_fifo4"], v["rf_fifo2"], v["rf_queue_tick"]):
        m = Machine(image, cfg, syms)
        m.run(entry)
        assert m.native_sends + m.queue_dispatches == 1
        m.run(syms["sweep_start"])
        m.deadline()
        m.tick()
        m.run(entry)
        assert m.native_sends + m.queue_dispatches == 1
        m.run(syms["sweep_stop"])
        m.run(entry)
        assert m.native_sends + m.queue_dispatches == 2
    for batches in (1, 2, 3, 4):
        m = Machine(image, cfg, syms)
        m.run(syms["sweep_start"])
        for _ in range(batches):
            m.deadline()
            m.tick()
        m.write(syms["RF_CACHE"] + 1, 1)
        m.deadline()
        m.tick()
        assert not m.read(syms["STATE"]) and m.read(syms["RF_CACHE"] + 1) == 1
        assert m.read(syms["STATE"] + 3) == 0
        m.write(syms["RF_CACHE"] + 2, 1)
        start = len(m.frames)
        for _ in range(5):
            m.deadline()
            m.tick()
        assert m.frames[start:] == expected_pair(0, 0)
        m.run(syms["sweep_stop"])
    for owned in (False, True):
        m = Machine(image, cfg, syms)
        m.run(syms["sweep_start"])
        if owned:
            m.deadline()
            m.tick()
        m.deadline()
        m.cancel_at_mask = True
        m.tick()
        assert not m.read(syms["STATE"])
    m = Machine(image, cfg, syms)
    m.legacy_probe = True
    m.run(syms["sweep_start"])
    m.write(syms["RF_DISABLED"], 2)
    m.deadline()
    m.tick()
    assert not m.frames and m.read(syms["RF_DISABLED"]) == 1
    m.tick()
    assert len(m.frames) == 8 and m.read(syms["RF_DISABLED"]) == 0
    m.write(syms["RF_LOCK"], 2)
    m.deadline()
    m.tick()
    assert not m.read(syms["STATE"]) and m.read(syms["RF_LOCK"]) == 2
    print(f"[{target_name}] RF FIFO/queue gating, yield/recovery, countdown & cancel races PASSED.")

    # 3. Full 3200-pair RF sweep verification
    for original_channel, original_id in ((0, 0), (5, 1), (15, 72), (31, 99)):
        m = Machine(image, cfg, syms, original_channel, original_id)
        m.now = 0xFFFFFFF0
        m.run(syms["sweep_start"])
        m.tick()
        assert not m.frames
        for channel in range(32):
            for wireless_id in range(100):
                start = len(m.frames)
                for batch in range(5):
                    m.deadline()
                    if batch == 4:
                        m.now = (m.now - 1) & 0xFFFFFFFF
                        m.tick()
                        assert len(m.frames) == start + 32
                        m.deadline()
                    m.tick()
                    if batch == 3:
                        assert m.read(syms["STATE"] + 4, 4) == (m.now + 15) & 0xFFFFFFFF
                assert m.frames[start:] == expected_pair(channel, wireless_id)
        assert m.read(syms["STATE"] + 1) == 1 and m.read(syms["STATE"]) == 1
        assert (m.read(syms["STATE"] + 2), m.read(syms["STATE"] + 8), m.read(syms["STATE"] + 3)) == (0, 0, 0)
        assert len(m.frames) == 108800
        assert all(c > 0 for c in m.keep_awake_calls)
        # Verify continuous wrap into round 2: CH 01 / ID 00 fires cleanly.
        for _ in range(5):
            m.deadline()
            m.tick()
        assert m.frames[108800:] == expected_pair(0, 0)
        assert (m.read(syms["STATE"] + 2), m.read(syms["STATE"] + 8), m.read(syms["STATE"] + 3)) == (0, 1, 0)
        m.run(syms["sweep_stop"])
        assert not m.read(syms["STATE"]) and not m.read(syms["STATE"] + 1)
        assert (m.channel, m.radio_id) == (original_channel, original_id)
        assert m.frequency_changes == 32 + 2 * int(original_channel != 0)
        assert m.id_changes == 3200 + 2 * int(original_id != 0)
    print(f"[{target_name}] Full 3200 CH/ID x 108800 frames + round-2 wrap & keep-awake (4 start states) PASSED.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", default="all", help="x3pro-c, x3pro-s, x3pro-n, or all")
    p.add_argument("--dist-dir", type=Path, default=None)
    args = p.parse_args()
    targets = ["x3pro-c", "x3pro-s", "x3pro-n"] if args.target == "all" else [args.target]
    for t in targets:
        verify_target(t, args.dist_dir)


if __name__ == "__main__":
    main()
