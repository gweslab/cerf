#include "cgl_send.h"

void CglSend(UINT op, UINT type, UINT count, const CglWord* args) {
    if (!CglEnter()) return;
    CglOp(op, type, count, args);
    CglLeave();
}

void CglSend0(UINT op) {
    CglSend(op, cv::kGlesArgInt, 0u, NULL);
}

void CglSend1(UINT op, UINT type, CglWord a) {
    CglSend(op, type, 1u, &a);
}

void CglSend2(UINT op, UINT type, CglWord a, CglWord b) {
    CglWord args[2];
    args[0] = a;
    args[1] = b;
    CglSend(op, type, 2u, args);
}

void CglSend3(UINT op, UINT type, CglWord a, CglWord b, CglWord c) {
    CglWord args[3];
    args[0] = a;
    args[1] = b;
    args[2] = c;
    CglSend(op, type, 3u, args);
}

void CglSend4(UINT op, UINT type, CglWord a, CglWord b, CglWord c, CglWord d) {
    CglWord args[4];
    args[0] = a;
    args[1] = b;
    args[2] = c;
    args[3] = d;
    CglSend(op, type, 4u, args);
}

void CglSendParams(UINT op, UINT type, UINT lead, const CglWord* leading, UINT count, const CglWord* values) {
    CglWord args[2 + 4];
    UINT    i;
    for (i = 0; i < lead; ++i) args[i] = leading[i];
    for (i = 0; i < count; ++i) args[lead + i] = values[i];
    CglSend(op, type, lead + count, args);
}

void CglSendFloats(UINT op, UINT count, const GLfloat* values) {
    CglWord args[16];
    UINT    i;
    for (i = 0; i < count && i < 16u; ++i) args[i] = CglBits(values[i]);
    CglSend(op, cv::kGlesArgFloat, count, args);
}
