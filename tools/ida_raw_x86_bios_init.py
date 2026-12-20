import os
import sys

import ida_auto
import ida_bytes
import ida_funcs
import ida_ida
import ida_segment
import ida_ua
import idautils
import idc

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ida_raw_firmware

ida_ida.inf_set_app_bitness(16)
start, end = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
ida_bytes.del_items(start, ida_bytes.DELIT_SIMPLE, end - start)
for base in range(start, end, 0x10000):
    ida_segment.del_segm(base, ida_segment.SEGMOD_KEEP)
for base in range(start, end, 0x10000):
    seg = ida_segment.segment_t()
    seg.start_ea = base
    seg.end_ea = min(base + 0x10000, end)
    seg.sel = ida_segment.setup_selector(base >> 4)
    seg.bitness = 0
    seg.type = ida_segment.SEG_CODE
    seg.perm = ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC
    ida_segment.add_segm_ex(seg, f"bios_{base >> 4:04X}", "CODE", ida_segment.ADDSEG_NOSREG)
ida_funcs.add_func(end - 0x10)
for entry in idc.ARGV[1:]:
    ida_funcs.add_func(int(entry, 16))
ida_auto.auto_wait()


def rom_stack_returns():
    for seg_ea in idautils.Segments():
        for head in idautils.Heads(seg_ea, idc.get_segm_end(seg_ea)):
            if idc.print_insn_mnem(head) != "mov" or idc.print_operand(head, 0) != "sp":
                continue
            if idc.get_operand_type(head, 1) != idc.o_imm:
                continue
            if idc.print_insn_mnem(idc.next_head(head, idc.get_segm_end(seg_ea))) != "jmp":
                continue
            frame = head & ~0xFFFF
            slot  = frame + (idc.get_operand_value(head, 1) & 0xFFFF)
            yield slot, frame + ida_bytes.get_word(slot)


tried = set()
while True:
    fresh = [(slot, ret) for slot, ret in rom_stack_returns()
             if ret not in tried and not ida_bytes.is_code(ida_bytes.get_flags(ret))]
    if not fresh:
        break
    for slot, ret in fresh:
        tried.add(ret)
        ida_bytes.del_items(slot, ida_bytes.DELIT_SIMPLE, 2)
        ida_bytes.create_word(slot, 2)
        ida_ua.create_insn(ret)
    ida_auto.auto_wait()

ida_raw_firmware.serve()
