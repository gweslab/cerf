#include "cgl_params.h"
#include "cgl_query.h"
#include "cgl_send.h"

static const UINT kF = cv::kGlesArgFloat;

static void Floats1(UINT op, GLfloat a) { CglSend1(op, kF, CglBits(a)); }
static void Floats2(UINT op, GLfloat a, GLfloat b) { CglSend2(op, kF, CglBits(a), CglBits(b)); }
static void Floats3(UINT op, GLfloat a, GLfloat b, GLfloat c) {
    CglSend3(op, kF, CglBits(a), CglBits(b), CglBits(c));
}
static void Floats4(UINT op, GLfloat a, GLfloat b, GLfloat c, GLfloat d) {
    CglSend4(op, kF, CglBits(a), CglBits(b), CglBits(c), CglBits(d));
}

static void Params(UINT op, UINT lead, GLenum a, GLenum b, UINT count, const GLfloat* values) {
    CglWord leading[2];
    CglWord bits[4];
    UINT    i;
    leading[0] = a;
    leading[1] = b;
    for (i = 0; i < count; ++i) bits[i] = CglBits(values[i]);
    CglSendParams(op, kF, lead, leading, count, bits);
}

extern "C" void GL_APIENTRY glAlphaFunc(GLenum func, GLclampf ref) {
    CglSend2(cv::kGlesOpAlphaFunc, kF, func, CglBits(ref));
}
extern "C" void GL_APIENTRY glClearColor(GLclampf r, GLclampf g, GLclampf b, GLclampf a) {
    Floats4(cv::kGlesOpClearColor, r, g, b, a);
}
extern "C" void GL_APIENTRY glClearDepthf(GLclampf depth) { Floats1(cv::kGlesOpClearDepth, depth); }
extern "C" void GL_APIENTRY glColor4f(GLfloat r, GLfloat g, GLfloat b, GLfloat a) { Floats4(cv::kGlesOpColor4, r, g, b, a); }
extern "C" void GL_APIENTRY glDepthRangef(GLclampf n, GLclampf f) { Floats2(cv::kGlesOpDepthRange, n, f); }
extern "C" void GL_APIENTRY glLineWidth(GLfloat width) { Floats1(cv::kGlesOpLineWidth, width); }
extern "C" void GL_APIENTRY glPointSize(GLfloat size) { Floats1(cv::kGlesOpPointSize, size); }
extern "C" void GL_APIENTRY glPolygonOffset(GLfloat factor, GLfloat units) { Floats2(cv::kGlesOpPolygonOffset, factor, units); }
extern "C" void GL_APIENTRY glSampleCoverage(GLclampf value, GLboolean invert) {
    CglSend2(cv::kGlesOpSampleCoverage, kF, CglBits(value), invert);
}
extern "C" void GL_APIENTRY glNormal3f(GLfloat x, GLfloat y, GLfloat z) { Floats3(cv::kGlesOpNormal3, x, y, z); }
extern "C" void GL_APIENTRY glMultiTexCoord4f(GLenum target, GLfloat s, GLfloat t, GLfloat r, GLfloat q) {
    const GLfloat values[4] = {s, t, r, q};
    Params(cv::kGlesOpMultiTexCoord4, 1u, target, 0u, 4u, values);
}

extern "C" void GL_APIENTRY glLoadMatrixf(const GLfloat* m) { CglSendFloats(cv::kGlesOpLoadMatrix, 16u, m); }
extern "C" void GL_APIENTRY glMultMatrixf(const GLfloat* m) { CglSendFloats(cv::kGlesOpMultMatrix, 16u, m); }
extern "C" void GL_APIENTRY glRotatef(GLfloat angle, GLfloat x, GLfloat y, GLfloat z) {
    Floats4(cv::kGlesOpRotate, angle, x, y, z);
}
extern "C" void GL_APIENTRY glScalef(GLfloat x, GLfloat y, GLfloat z) { Floats3(cv::kGlesOpScale, x, y, z); }
extern "C" void GL_APIENTRY glTranslatef(GLfloat x, GLfloat y, GLfloat z) { Floats3(cv::kGlesOpTranslate, x, y, z); }

static void Frustum(UINT op, GLfloat l, GLfloat r, GLfloat b, GLfloat t, GLfloat n, GLfloat f) {
    const GLfloat values[6] = {l, r, b, t, n, f};
    CglSendFloats(op, 6u, values);
}
extern "C" void GL_APIENTRY glFrustumf(GLfloat l, GLfloat r, GLfloat b, GLfloat t, GLfloat n, GLfloat f) {
    Frustum(cv::kGlesOpFrustum, l, r, b, t, n, f);
}
extern "C" void GL_APIENTRY glOrthof(GLfloat l, GLfloat r, GLfloat b, GLfloat t, GLfloat n, GLfloat f) {
    Frustum(cv::kGlesOpOrtho, l, r, b, t, n, f);
}
extern "C" void GL_APIENTRY glClipPlanef(GLenum plane, const GLfloat* equation) {
    Params(cv::kGlesOpClipPlane, 1u, plane, 0u, 4u, equation);
}

extern "C" void GL_APIENTRY glLightf(GLenum light, GLenum pname, GLfloat param) {
    Params(cv::kGlesOpLight, 2u, light, pname, 1u, &param);
}
extern "C" void GL_APIENTRY glLightfv(GLenum light, GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpLight, 2u, light, pname, CglLightValues(pname), params);
}
extern "C" void GL_APIENTRY glLightModelf(GLenum pname, GLfloat param) {
    Params(cv::kGlesOpLightModel, 1u, pname, 0u, 1u, &param);
}
extern "C" void GL_APIENTRY glLightModelfv(GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpLightModel, 1u, pname, 0u, CglLightModelValues(pname), params);
}
extern "C" void GL_APIENTRY glMaterialf(GLenum face, GLenum pname, GLfloat param) {
    Params(cv::kGlesOpMaterial, 2u, face, pname, 1u, &param);
}
extern "C" void GL_APIENTRY glMaterialfv(GLenum face, GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpMaterial, 2u, face, pname, CglMaterialValues(pname), params);
}
extern "C" void GL_APIENTRY glFogf(GLenum pname, GLfloat param) { Params(cv::kGlesOpFog, 1u, pname, 0u, 1u, &param); }
extern "C" void GL_APIENTRY glFogfv(GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpFog, 1u, pname, 0u, CglFogValues(pname), params);
}
extern "C" void GL_APIENTRY glTexEnvf(GLenum target, GLenum pname, GLfloat param) {
    Params(cv::kGlesOpTexEnv, 2u, target, pname, 1u, &param);
}
extern "C" void GL_APIENTRY glTexEnvfv(GLenum target, GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpTexEnv, 2u, target, pname, CglTexEnvValues(pname), params);
}
extern "C" void GL_APIENTRY glTexParameterf(GLenum target, GLenum pname, GLfloat param) {
    Params(cv::kGlesOpTexParameter, 2u, target, pname, 1u, &param);
}
extern "C" void GL_APIENTRY glTexParameterfv(GLenum target, GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpTexParameter, 2u, target, pname, CglTexParameterValues(pname), params);
}
extern "C" void GL_APIENTRY glPointParameterf(GLenum pname, GLfloat param) {
    Params(cv::kGlesOpPointParameter, 1u, pname, 0u, 1u, &param);
}
extern "C" void GL_APIENTRY glPointParameterfv(GLenum pname, const GLfloat* params) {
    Params(cv::kGlesOpPointParameter, 1u, pname, 0u, CglPointParameterValues(pname), params);
}

extern "C" void GL_APIENTRY glGetFloatv(GLenum pname, GLfloat* params) {
    CglWord values[CGL_MAX_QUERY_VALUES];
    CglWord lead = pname;
    UINT    n    = CglQueryValues(cv::kGlesOpGetValues, 1u, &lead, cv::kGlesValueFloat, values, CGL_MAX_QUERY_VALUES);
    UINT    i;
    for (i = 0; i < n && i < CGL_MAX_QUERY_VALUES; ++i) params[i] = CglFloat(values[i]);
}

static void GetPair(UINT op, GLenum a, GLenum b, GLfloat* params) {
    CglWord lead[2];
    lead[0] = a;
    lead[1] = b;
    CglQueryValues(op, 2u, lead, cv::kGlesValueFloat, (CglWord*)params, 4u);
}

extern "C" void GL_APIENTRY glGetLightfv(GLenum light, GLenum pname, GLfloat* params) {
    GetPair(cv::kGlesOpGetLight, light, pname, params);
}
extern "C" void GL_APIENTRY glGetMaterialfv(GLenum face, GLenum pname, GLfloat* params) {
    GetPair(cv::kGlesOpGetMaterial, face, pname, params);
}
extern "C" void GL_APIENTRY glGetTexEnvfv(GLenum target, GLenum pname, GLfloat* params) {
    GetPair(cv::kGlesOpGetTexEnv, target, pname, params);
}
extern "C" void GL_APIENTRY glGetTexParameterfv(GLenum target, GLenum pname, GLfloat* params) {
    GetPair(cv::kGlesOpGetTexParameter, target, pname, params);
}
extern "C" void GL_APIENTRY glGetClipPlanef(GLenum plane, GLfloat* equation) {
    CglWord lead = plane;
    CglQueryValues(cv::kGlesOpGetClipPlane, 1u, &lead, cv::kGlesValueFloat, (CglWord*)equation, 4u);
}
