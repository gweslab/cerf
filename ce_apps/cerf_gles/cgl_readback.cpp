#include "cgl_readback.h"

#include "cgl_channel.h"

#include <string.h>

UINT CglReadTexelBytes(const CglSurface* read, GLenum format, GLenum type) {
    return cv::GlesReadTexelBytes(format, type, read->config->color_format);
}

static void ReadBlock(CglContext* ctx, GLint x, GLint y, UINT width, UINT height, GLenum format, GLenum type,
                      UINT texel, BYTE* out, UINT out_stride) {
    const UINT row    = width * texel;
    const UINT stride = cv::GlesRowStride(row, ctx->pack_alignment);
    const UINT rows   = (CglReplyBytes() - row) / stride + 1u;
    UINT       done   = 0u;
    while (done < height) {
        const UINT  band = height - done < rows ? height - done : rows;
        CglWord     args[6];
        const BYTE* reply;
        UINT        r;
        args[0] = (CglWord)x;
        args[1] = (CglWord)(y + (GLint)done);
        args[2] = width;
        args[3] = band;
        args[4] = format;
        args[5] = type;
        CglOp(cv::kGlesOpReadPixels, cv::kGlesArgInt, 6u, args);
        reply = CglSubmit();
        for (r = 0; r < band; ++r) memcpy(out + (done + r) * out_stride, reply + r * stride, row);
        done += band;
    }
}

void CglReadback(CglContext* ctx, const CglSurface* read, GLint x, GLint y, GLsizei width, GLsizei height,
                 GLenum format, GLenum type, BYTE* out) {
    const UINT texel      = CglReadTexelBytes(read, format, type);
    const UINT out_stride = cv::GlesRowStride((UINT)width * texel, ctx->pack_alignment);
    const UINT columns    = CglReplyBytes() / texel;
    UINT       done       = 0u;
    while (done < (UINT)width) {
        const UINT block = (UINT)width - done < columns ? (UINT)width - done : columns;
        ReadBlock(ctx, x + (GLint)done, y, block, (UINT)height, format, type, texel, out + done * texel, out_stride);
        done += block;
    }
}
