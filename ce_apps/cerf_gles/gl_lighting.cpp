#include "cgl_params.h"
#include "cgl_send.h"

static const UINT kX = cv::kGlesArgFixed;
static const UINT kI = cv::kGlesArgInt;

static void Pair(UINT op, UINT type, GLenum a, GLenum b, UINT count, const CglWord* values) {
    CglWord lead[2];
    lead[0] = a;
    lead[1] = b;
    CglSendParams(op, type, 2u, lead, count, values);
}

static void Single(UINT op, UINT type, GLenum a, UINT count, const CglWord* values) {
    CglWord lead = a;
    CglSendParams(op, type, 1u, &lead, count, values);
}

extern "C" void GL_APIENTRY glLightx(GLenum light, GLenum pname, GLfixed param) {
    Pair(cv::kGlesOpLight, kX, light, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glLightxv(GLenum light, GLenum pname, const GLfixed* params) {
    Pair(cv::kGlesOpLight, kX, light, pname, CglLightValues(pname), (const CglWord*)params);
}

extern "C" void GL_APIENTRY glLightModelx(GLenum pname, GLfixed param) {
    Single(cv::kGlesOpLightModel, kX, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glLightModelxv(GLenum pname, const GLfixed* params) {
    Single(cv::kGlesOpLightModel, kX, pname, CglLightModelValues(pname), (const CglWord*)params);
}

extern "C" void GL_APIENTRY glMaterialx(GLenum face, GLenum pname, GLfixed param) {
    Pair(cv::kGlesOpMaterial, kX, face, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glMaterialxv(GLenum face, GLenum pname, const GLfixed* params) {
    Pair(cv::kGlesOpMaterial, kX, face, pname, CglMaterialValues(pname), (const CglWord*)params);
}

extern "C" void GL_APIENTRY glFogx(GLenum pname, GLfixed param) {
    Single(cv::kGlesOpFog, kX, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glFogxv(GLenum pname, const GLfixed* params) {
    Single(cv::kGlesOpFog, kX, pname, CglFogValues(pname), (const CglWord*)params);
}

extern "C" void GL_APIENTRY glTexEnvx(GLenum target, GLenum pname, GLfixed param) {
    Pair(cv::kGlesOpTexEnv, kX, target, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glTexEnvxv(GLenum target, GLenum pname, const GLfixed* params) {
    Pair(cv::kGlesOpTexEnv, kX, target, pname, CglTexEnvValues(pname), (const CglWord*)params);
}
extern "C" void GL_APIENTRY glTexEnvi(GLenum target, GLenum pname, GLint param) {
    Pair(cv::kGlesOpTexEnv, kI, target, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glTexEnviv(GLenum target, GLenum pname, const GLint* params) {
    Pair(cv::kGlesOpTexEnv, kI, target, pname, CglTexEnvValues(pname), (const CglWord*)params);
}

extern "C" void GL_APIENTRY glTexParameterx(GLenum target, GLenum pname, GLfixed param) {
    Pair(cv::kGlesOpTexParameter, kX, target, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glTexParameterxv(GLenum target, GLenum pname, const GLfixed* params) {
    Pair(cv::kGlesOpTexParameter, kX, target, pname, CglTexParameterValues(pname), (const CglWord*)params);
}
extern "C" void GL_APIENTRY glTexParameteri(GLenum target, GLenum pname, GLint param) {
    Pair(cv::kGlesOpTexParameter, kI, target, pname, 1u, (const CglWord*)&param);
}
extern "C" void GL_APIENTRY glTexParameteriv(GLenum target, GLenum pname, const GLint* params) {
    Pair(cv::kGlesOpTexParameter, kI, target, pname, CglTexParameterValues(pname), (const CglWord*)params);
}
