#include "cgl_query.h"

#include "cgl_send.h"

static const UINT kI = cv::kGlesArgInt;

UINT CglQueryValues(UINT op, UINT lead, const CglWord* leading, UINT value_type, CglWord* out, UINT capacity) {
    CglWord     args[3];
    const BYTE* reply;
    UINT        count, i;
    if (!CglEnter()) return 0u;
    for (i = 0; i < lead; ++i) args[i] = leading[i];
    args[lead] = value_type;
    CglOp(op, kI, lead + 1u, args);
    reply = CglSubmit();
    count = CglReplyWord(reply, 0u);
    for (i = 0; i < count && i < capacity; ++i) out[i] = CglReplyWord(reply, 1u + i);
    CglLeave();
    return count;
}

static UINT Values(GLenum pname, UINT type, CglWord* out) {
    CglWord lead = pname;
    return CglQueryValues(cv::kGlesOpGetValues, 1u, &lead, type, out, CGL_MAX_QUERY_VALUES);
}

extern "C" void GL_APIENTRY glGetIntegerv(GLenum pname, GLint* params) {
    CglWord values[CGL_MAX_QUERY_VALUES];
    UINT    n = Values(pname, cv::kGlesValueInt, values), i;
    for (i = 0; i < n && i < CGL_MAX_QUERY_VALUES; ++i) params[i] = (GLint)values[i];
}

extern "C" void GL_APIENTRY glGetFixedv(GLenum pname, GLfixed* params) {
    CglWord values[CGL_MAX_QUERY_VALUES];
    UINT    n = Values(pname, cv::kGlesValueFixed, values), i;
    for (i = 0; i < n && i < CGL_MAX_QUERY_VALUES; ++i) params[i] = (GLfixed)values[i];
}

extern "C" void GL_APIENTRY glGetBooleanv(GLenum pname, GLboolean* params) {
    CglWord values[CGL_MAX_QUERY_VALUES];
    UINT    n = Values(pname, cv::kGlesValueBool, values), i;
    for (i = 0; i < n && i < CGL_MAX_QUERY_VALUES; ++i) params[i] = values[i] ? GL_TRUE : GL_FALSE;
}

static void Pair(UINT op, GLenum a, GLenum b, UINT type, CglWord* out) {
    CglWord lead[2];
    lead[0] = a;
    lead[1] = b;
    CglQueryValues(op, 2u, lead, type, out, 4u);
}

extern "C" void GL_APIENTRY glGetLightxv(GLenum light, GLenum pname, GLfixed* params) {
    Pair(cv::kGlesOpGetLight, light, pname, cv::kGlesValueFixed, (CglWord*)params);
}
extern "C" void GL_APIENTRY glGetMaterialxv(GLenum face, GLenum pname, GLfixed* params) {
    Pair(cv::kGlesOpGetMaterial, face, pname, cv::kGlesValueFixed, (CglWord*)params);
}
extern "C" void GL_APIENTRY glGetTexEnviv(GLenum target, GLenum pname, GLint* params) {
    Pair(cv::kGlesOpGetTexEnv, target, pname, cv::kGlesValueInt, (CglWord*)params);
}
extern "C" void GL_APIENTRY glGetTexEnvxv(GLenum target, GLenum pname, GLfixed* params) {
    Pair(cv::kGlesOpGetTexEnv, target, pname, cv::kGlesValueFixed, (CglWord*)params);
}
extern "C" void GL_APIENTRY glGetTexParameteriv(GLenum target, GLenum pname, GLint* params) {
    Pair(cv::kGlesOpGetTexParameter, target, pname, cv::kGlesValueInt, (CglWord*)params);
}
extern "C" void GL_APIENTRY glGetTexParameterxv(GLenum target, GLenum pname, GLfixed* params) {
    Pair(cv::kGlesOpGetTexParameter, target, pname, cv::kGlesValueFixed, (CglWord*)params);
}

extern "C" void GL_APIENTRY glGetClipPlanex(GLenum plane, GLfixed* equation) {
    CglWord lead = plane;
    CglQueryValues(cv::kGlesOpGetClipPlane, 1u, &lead, cv::kGlesValueFixed, (CglWord*)equation, 4u);
}

extern "C" void GL_APIENTRY glGetBufferParameteriv(GLenum target, GLenum pname, GLint* params) {
    Pair(cv::kGlesOpGetBufferParameter, target, pname, cv::kGlesValueInt, (CglWord*)params);
}

static CglWord Word(UINT op, CglWord arg) {
    const BYTE* reply;
    CglWord     value;
    if (!CglEnter()) return 0u;
    CglOp1(op, kI, arg);
    reply = CglSubmit();
    value = CglReplyWord(reply, 1u);
    CglLeave();
    return value;
}

extern "C" GLboolean GL_APIENTRY glIsEnabled(GLenum cap) {
    return Word(cv::kGlesOpIsEnabled, cap) ? GL_TRUE : GL_FALSE;
}
extern "C" GLboolean GL_APIENTRY glIsTexture(GLuint texture) {
    return Word(cv::kGlesOpIsTexture, texture) ? GL_TRUE : GL_FALSE;
}
extern "C" GLboolean GL_APIENTRY glIsBuffer(GLuint buffer) {
    return Word(cv::kGlesOpIsBuffer, buffer) ? GL_TRUE : GL_FALSE;
}

extern "C" GLenum GL_APIENTRY glGetError(void) {
    CglContext* ctx = CglEnter();
    const BYTE* reply;
    GLenum      error;
    if (!ctx) return GL_NO_ERROR;
    if (ctx->error != GL_NO_ERROR) {
        error      = ctx->error;
        ctx->error = GL_NO_ERROR;
        CglLeave();
        return error;
    }
    CglOp0(cv::kGlesOpGetError);
    reply = CglSubmit();
    error = (GLenum)CglReplyWord(reply, 1u);
    CglLeave();
    return error;
}

extern "C" GLbitfield GL_APIENTRY glQueryMatrixxOES(GLfixed* mantissa, GLint* exponent) {
    const BYTE* reply;
    GLbitfield  status;
    UINT        i;
    if (!CglEnter()) return 0xFFFFu;
    CglOp0(cv::kGlesOpQueryMatrix);
    reply  = CglSubmit();
    status = CglReplyWord(reply, 0u);
    for (i = 0; i < 16u; ++i) {
        mantissa[i] = (GLfixed)CglReplyWord(reply, 1u + i);
        exponent[i] = (GLint)CglReplyWord(reply, 17u + i);
    }
    CglLeave();
    return status;
}
