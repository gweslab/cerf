import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "tools"))
from build_ce_app import run_app

SOURCES = ["cgl_main.cpp", "cgl_channel.cpp", "cgl_context.cpp", "cgl_send.cpp", "cgl_params.cpp",
           "cgl_readback.cpp", "cgl_visible.cpp", "cgl_names.cpp",
           "egl_config.cpp", "egl_display.cpp", "egl_surface.cpp", "egl_context.cpp", "egl_swap.cpp",
           "egl_proc.cpp",
           "gl_state.cpp", "gl_transform.cpp", "gl_lighting.cpp", "gl_texture.cpp", "gl_buffer.cpp",
           "gl_draw.cpp", "gl_query.cpp", "gl_strings.cpp"]

COMMON = dict(type="dll", entry="DllMain", libs=["coredll"], arch="arm",
              extra_includes=[str(REPO / "libCerfCore" / "external" / "khronos"),
                              str(REPO / "ce_apps" / "cerf_guest" / "include")],
              coredll_def=str(REPO / "ce_apps" / "cerf_guest" / "coredll_byname.def"))

VARIANTS = [
    dict(COMMON, target="libGLES_CL.dll", sources=SOURCES, def_file=str(HERE / "libGLES_CL.def"),
         forced_include=["cgl_profile_cl.h"], obj_dir="obj_cl"),
    dict(COMMON, target="libGLES_CM.dll", sources=SOURCES + ["gl_float.cpp"], def_file=str(HERE / "libGLES_CM.def"),
         forced_include=["cgl_profile_cm.h"], obj_dir="obj_cm"),
]

if __name__ == "__main__":
    sys.exit(run_app(HERE, VARIANTS))
