import os

import ida_auto
import ida_funcs
import ida_idp
import ida_segment
import ida_segregs


def raw_segment(thumb):
    seg = ida_segment.getseg(0)
    ida_segment.set_segm_addressing(seg, 1)
    t_reg = ida_idp.str2reg("T")
    t_value = 1 if thumb else 0
    ida_segregs.set_default_sreg_value(seg, t_reg, t_value)
    ida_segregs.split_sreg_range(seg.start_ea, t_reg, t_value, ida_segregs.SR_user)
    return seg


def add_prologue_functions(seg, step, is_prologue):
    for ea in range(seg.start_ea, seg.end_ea - 4, step):
        if ida_funcs.get_func(ea):
            continue
        if is_prologue(ea):
            ida_funcs.add_func(ea)
    ida_auto.auto_wait()


def serve():
    init = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ida_init_and_serve.py")
    exec(compile(open(init).read(), init, "exec"), {"__file__": init, "__name__": "__main__"})
