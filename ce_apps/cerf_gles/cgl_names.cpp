#include "cgl_names.h"

#include "cgl_channel.h"

#define CGL_DELETE_CHUNK 64u

void CglGenNames(UINT op, GLsizei n, GLuint* names) {
    const UINT  chunk = CglReplyBytes() / 4u;
    GLsizei     done  = 0;
    CglContext* ctx   = CglEnter();
    if (!ctx) return;
    if (n < 0) CglSetError(ctx, GL_INVALID_VALUE);
    while (done < n) {
        const UINT  count = (UINT)(n - done) < chunk ? (UINT)(n - done) : chunk;
        const BYTE* reply;
        UINT        i;
        CglOp1(op, cv::kGlesArgInt, count);
        reply = CglSubmit();
        for (i = 0; i < count; ++i) names[done + (GLsizei)i] = CglReplyWord(reply, i);
        done += (GLsizei)count;
    }
    CglLeave();
}

void CglDeleteNames(UINT op, GLsizei n, const GLuint* names, CglForgetName forget) {
    GLsizei     done = 0;
    CglContext* ctx  = CglEnter();
    if (!ctx) return;
    if (n < 0) CglSetError(ctx, GL_INVALID_VALUE);
    while (done < n) {
        const UINT count = (UINT)(n - done) < CGL_DELETE_CHUNK ? (UINT)(n - done) : CGL_DELETE_CHUNK;
        UINT       i;
        if (forget)
            for (i = 0; i < count; ++i)
                if (names[done + (GLsizei)i] != 0u) forget(ctx, names[done + (GLsizei)i]);
        CglOp(op, cv::kGlesArgInt, count, (const CglWord*)(names + done));
        done += (GLsizei)count;
    }
    CglLeave();
}
