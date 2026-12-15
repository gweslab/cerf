import os
import sys

import ida_auto
import ida_bytes
import ida_funcs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ida_raw_firmware

VECTOR_ENTRIES = 64

seg = ida_raw_firmware.raw_segment(thumb=True)

size = seg.end_ea - seg.start_ea
for i in range(1, VECTOR_ENTRIES):
    v = ida_bytes.get_dword(i * 4)
    if v & 1 and v < size:
        ida_funcs.add_func(v & ~1)
ida_auto.auto_wait()


def thumb_push_lr(ea):
    b0 = ida_bytes.get_byte(ea)
    b1 = ida_bytes.get_byte(ea + 1)
    b3 = ida_bytes.get_byte(ea + 3)
    wide_push = b0 == 0x2D and b1 == 0xE9 and (b3 & 0x40)
    narrow_push = b1 == 0xB5
    return wide_push or narrow_push


ida_raw_firmware.add_prologue_functions(seg, 2, thumb_push_lr)
ida_raw_firmware.serve()
