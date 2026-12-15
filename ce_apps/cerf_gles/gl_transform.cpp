#include "cgl_send.h"

static const UINT kX = cv::kGlesArgFixed;
static const UINT kI = cv::kGlesArgInt;

extern "C" void GL_APIENTRY glMatrixMode(GLenum mode) { CglSend1(cv::kGlesOpMatrixMode, kI, mode); }
extern "C" void GL_APIENTRY glLoadIdentity(void) { CglSend0(cv::kGlesOpLoadIdentity); }
extern "C" void GL_APIENTRY glLoadMatrixx(const GLfixed* m) { CglSend(cv::kGlesOpLoadMatrix, kX, 16u, (const CglWord*)m); }
extern "C" void GL_APIENTRY glMultMatrixx(const GLfixed* m) { CglSend(cv::kGlesOpMultMatrix, kX, 16u, (const CglWord*)m); }
extern "C" void GL_APIENTRY glPushMatrix(void) { CglSend0(cv::kGlesOpPushMatrix); }
extern "C" void GL_APIENTRY glPopMatrix(void) { CglSend0(cv::kGlesOpPopMatrix); }

extern "C" void GL_APIENTRY glRotatex(GLfixed angle, GLfixed x, GLfixed y, GLfixed z) {
    CglSend4(cv::kGlesOpRotate, kX, angle, x, y, z);
}
extern "C" void GL_APIENTRY glScalex(GLfixed x, GLfixed y, GLfixed z) { CglSend3(cv::kGlesOpScale, kX, x, y, z); }
extern "C" void GL_APIENTRY glTranslatex(GLfixed x, GLfixed y, GLfixed z) {
    CglSend3(cv::kGlesOpTranslate, kX, x, y, z);
}

static void Frustum(UINT op, GLfixed l, GLfixed r, GLfixed b, GLfixed t, GLfixed n, GLfixed f) {
    CglWord args[6];
    args[0] = l;
    args[1] = r;
    args[2] = b;
    args[3] = t;
    args[4] = n;
    args[5] = f;
    CglSend(op, kX, 6u, args);
}

extern "C" void GL_APIENTRY glFrustumx(GLfixed l, GLfixed r, GLfixed b, GLfixed t, GLfixed n, GLfixed f) {
    Frustum(cv::kGlesOpFrustum, l, r, b, t, n, f);
}
extern "C" void GL_APIENTRY glOrthox(GLfixed l, GLfixed r, GLfixed b, GLfixed t, GLfixed n, GLfixed f) {
    Frustum(cv::kGlesOpOrtho, l, r, b, t, n, f);
}

extern "C" void GL_APIENTRY glColor4x(GLfixed r, GLfixed g, GLfixed b, GLfixed a) {
    CglSend4(cv::kGlesOpColor4, kX, r, g, b, a);
}
extern "C" void GL_APIENTRY glColor4ub(GLubyte r, GLubyte g, GLubyte b, GLubyte a) {
    CglSend4(cv::kGlesOpColor4ub, kI, r, g, b, a);
}
extern "C" void GL_APIENTRY glNormal3x(GLfixed x, GLfixed y, GLfixed z) { CglSend3(cv::kGlesOpNormal3, kX, x, y, z); }

extern "C" void GL_APIENTRY glMultiTexCoord4x(GLenum target, GLfixed s, GLfixed t, GLfixed r, GLfixed q) {
    CglWord args[5];
    args[0] = target;
    args[1] = s;
    args[2] = t;
    args[3] = r;
    args[4] = q;
    CglSend(cv::kGlesOpMultiTexCoord4, kX, 5u, args);
}

extern "C" void GL_APIENTRY glClipPlanex(GLenum plane, const GLfixed* equation) {
    CglWord lead = plane;
    CglSendParams(cv::kGlesOpClipPlane, kX, 1u, &lead, 4u, (const CglWord*)equation);
}

extern "C" void GL_APIENTRY glCurrentPaletteMatrixOES(GLuint index) {
    CglSend1(cv::kGlesOpCurrentPaletteMatrix, kI, index);
}
extern "C" void GL_APIENTRY glLoadPaletteFromModelViewMatrixOES(void) {
    CglSend0(cv::kGlesOpLoadPaletteFromModelView);
}
