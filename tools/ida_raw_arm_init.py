import os
import sys

import ida_auto
import ida_bytes
import ida_funcs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ida_raw_firmware

seg = ida_raw_firmware.raw_segment(thumb=False)
ida_funcs.add_func(seg.start_ea)
ida_auto.auto_wait()


def arm_push_lr(ea):
    return (ida_bytes.get_dword(ea) & 0xFFFF4000) == 0xE92D4000


ida_raw_firmware.add_prologue_functions(seg, 4, arm_push_lr)
ida_raw_firmware.serve()
