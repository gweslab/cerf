#include "cgl_params.h"
#include "cgl_send.h"

static const UINT kX = cv::kGlesArgFixed;
static const UINT kI = cv::kGlesArgInt;

static void Capability(UINT op, GLenum cap, UINT on) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    if (cap == GL_TEXTURE_2D) ctx->texture_2d[ctx->server_active - GL_TEXTURE0] = on;
    if (cap == GL_LIGHTING) ctx->lighting = on;
    CglOp1(op, kI, cap);
    CglLeave();
}

extern "C" void GL_APIENTRY glEnable(GLenum cap) { Capability(cv::kGlesOpEnable, cap, 1u); }
extern "C" void GL_APIENTRY glDisable(GLenum cap) { Capability(cv::kGlesOpDisable, cap, 0u); }

extern "C" void GL_APIENTRY glActiveTexture(GLenum texture) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    if (texture >= GL_TEXTURE0 && texture < GL_TEXTURE0 + cv::kGlesTextureUnits) ctx->server_active = texture;
    CglOp1(cv::kGlesOpActiveTexture, kI, texture);
    CglLeave();
}

extern "C" void GL_APIENTRY glClientActiveTexture(GLenum texture) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    if (texture >= GL_TEXTURE0 && texture < GL_TEXTURE0 + cv::kGlesTextureUnits) ctx->client_active = texture;
    CglOp1(cv::kGlesOpClientActiveTexture, kI, texture);
    CglLeave();
}

extern "C" void GL_APIENTRY glClearColorx(GLfixed r, GLfixed g, GLfixed b, GLfixed a) {
    CglSend4(cv::kGlesOpClearColor, kX, r, g, b, a);
}
extern "C" void GL_APIENTRY glClearDepthx(GLfixed depth) { CglSend1(cv::kGlesOpClearDepth, kX, depth); }
extern "C" void GL_APIENTRY glClearStencil(GLint s) { CglSend1(cv::kGlesOpClearStencil, kI, (CglWord)s); }

extern "C" void GL_APIENTRY glColorMask(GLboolean r, GLboolean g, GLboolean b, GLboolean a) {
    CglSend4(cv::kGlesOpColorMask, kI, r, g, b, a);
}
extern "C" void GL_APIENTRY glDepthMask(GLboolean flag) { CglSend1(cv::kGlesOpDepthMask, kI, flag); }
extern "C" void GL_APIENTRY glStencilMask(GLuint mask) { CglSend1(cv::kGlesOpStencilMask, kI, mask); }

extern "C" void GL_APIENTRY glAlphaFuncx(GLenum func, GLclampx ref) { CglSend2(cv::kGlesOpAlphaFunc, kX, func, ref); }
extern "C" void GL_APIENTRY glBlendFunc(GLenum s, GLenum d) { CglSend2(cv::kGlesOpBlendFunc, kI, s, d); }
extern "C" void GL_APIENTRY glDepthFunc(GLenum func) { CglSend1(cv::kGlesOpDepthFunc, kI, func); }
extern "C" void GL_APIENTRY glDepthRangex(GLclampx n, GLclampx f) { CglSend2(cv::kGlesOpDepthRange, kX, n, f); }

extern "C" void GL_APIENTRY glStencilFunc(GLenum func, GLint ref, GLuint mask) {
    CglSend3(cv::kGlesOpStencilFunc, kI, func, (CglWord)ref, mask);
}
extern "C" void GL_APIENTRY glStencilOp(GLenum fail, GLenum zfail, GLenum zpass) {
    CglSend3(cv::kGlesOpStencilOp, kI, fail, zfail, zpass);
}
extern "C" void GL_APIENTRY glLogicOp(GLenum opcode) { CglSend1(cv::kGlesOpLogicOp, kI, opcode); }
extern "C" void GL_APIENTRY glCullFace(GLenum mode) { CglSend1(cv::kGlesOpCullFace, kI, mode); }
extern "C" void GL_APIENTRY glFrontFace(GLenum mode) { CglSend1(cv::kGlesOpFrontFace, kI, mode); }
extern "C" void GL_APIENTRY glShadeModel(GLenum mode) { CglSend1(cv::kGlesOpShadeModel, kI, mode); }

extern "C" void GL_APIENTRY glPolygonOffsetx(GLfixed factor, GLfixed units) {
    CglSend2(cv::kGlesOpPolygonOffset, kX, factor, units);
}
extern "C" void GL_APIENTRY glSampleCoveragex(GLclampx value, GLboolean invert) {
    CglSend2(cv::kGlesOpSampleCoverage, kX, value, invert);
}

extern "C" void GL_APIENTRY glScissor(GLint x, GLint y, GLsizei w, GLsizei h) {
    CglSend4(cv::kGlesOpScissor, kI, (CglWord)x, (CglWord)y, (CglWord)w, (CglWord)h);
}
extern "C" void GL_APIENTRY glViewport(GLint x, GLint y, GLsizei w, GLsizei h) {
    CglSend4(cv::kGlesOpViewport, kI, (CglWord)x, (CglWord)y, (CglWord)w, (CglWord)h);
}

extern "C" void GL_APIENTRY glLineWidthx(GLfixed width) { CglSend1(cv::kGlesOpLineWidth, kX, width); }
extern "C" void GL_APIENTRY glPointSizex(GLfixed size) { CglSend1(cv::kGlesOpPointSize, kX, size); }

extern "C" void GL_APIENTRY glPointParameterx(GLenum pname, GLfixed param) {
    CglSend2(cv::kGlesOpPointParameter, kX, pname, param);
}

extern "C" void GL_APIENTRY glPointParameterxv(GLenum pname, const GLfixed* params) {
    CglWord lead = pname;
    CglSendParams(cv::kGlesOpPointParameter, kX, 1u, &lead, CglPointParameterValues(pname), (const CglWord*)params);
}

extern "C" void GL_APIENTRY glHint(GLenum target, GLenum mode) { CglSend2(cv::kGlesOpHint, kI, target, mode); }

extern "C" void GL_APIENTRY glPixelStorei(GLenum pname, GLint param) {
    CglContext* ctx = CglEnter();
    if (!ctx) return;
    if (param == 1 || param == 2 || param == 4 || param == 8) {
        if (pname == GL_PACK_ALIGNMENT) ctx->pack_alignment = (UINT)param;
        if (pname == GL_UNPACK_ALIGNMENT) ctx->unpack_alignment = (UINT)param;
    }
    CglOp2(cv::kGlesOpPixelStore, kI, pname, (CglWord)param);
    CglLeave();
}

extern "C" void GL_APIENTRY glFlush(void) {
    if (!CglEnter()) return;
    CglSubmit();
    CglLeave();
}

extern "C" void GL_APIENTRY glFinish(void) {
    if (!CglEnter()) return;
    CglWaitIdle();
    CglLeave();
}
