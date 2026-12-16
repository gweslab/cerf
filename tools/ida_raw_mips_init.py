import os
import sys

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_segment

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ida_raw_firmware

ida_ida.inf_set_app_bitness(32)
seg = ida_segment.get_first_seg()
ida_segment.set_segm_addressing(seg, 1)
ida_funcs.add_func(seg.start_ea)
ida_auto.auto_wait()


def mips_stack_frame(ea):
    return (ida_bytes.get_dword(ea) & 0xFFFF8000) == 0x27BD8000


ida_raw_firmware.add_prologue_functions(seg, 4, mips_stack_frame)
ida_raw_firmware.serve()
