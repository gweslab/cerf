import os

import ida_auto
import ida_bytes
import ida_funcs
import ida_idp
import ida_segment
import ida_segregs

VECTOR_ENTRIES = 64

seg = ida_segment.getseg(0)
ida_segment.set_segm_addressing(seg, 1)
t_reg = ida_idp.str2reg("T")
ida_segregs.set_default_sreg_value(seg, t_reg, 1)
ida_segregs.split_sreg_range(seg.start_ea, t_reg, 1, ida_segregs.SR_user)

size = seg.end_ea - seg.start_ea
for i in range(1, VECTOR_ENTRIES):
    v = ida_bytes.get_dword(i * 4)
    if v & 1 and v < size:
        ida_funcs.add_func(v & ~1)
ida_auto.auto_wait()

for ea in range(seg.start_ea, seg.end_ea - 4, 2):
    if ida_funcs.get_func(ea):
        continue
    b0 = ida_bytes.get_byte(ea)
    b1 = ida_bytes.get_byte(ea + 1)
    b3 = ida_bytes.get_byte(ea + 3)
    wide_push = b0 == 0x2D and b1 == 0xE9 and (b3 & 0x40)
    narrow_push = b1 == 0xB5
    if wide_push or narrow_push:
        ida_funcs.add_func(ea)
ida_auto.auto_wait()

_init = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ida_init_and_serve.py")
exec(compile(open(_init).read(), _init, "exec"), {"__file__": _init, "__name__": "__main__"})
