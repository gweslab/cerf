#ifndef CGL_SEND_H
#define CGL_SEND_H

#include "cgl_channel.h"
#include "cgl_context.h"

void CglSend(UINT op, UINT type, UINT count, const CglWord* args);
void CglSend0(UINT op);
void CglSend1(UINT op, UINT type, CglWord a);
void CglSend2(UINT op, UINT type, CglWord a, CglWord b);
void CglSend3(UINT op, UINT type, CglWord a, CglWord b, CglWord c);
void CglSend4(UINT op, UINT type, CglWord a, CglWord b, CglWord c, CglWord d);
void CglSendParams(UINT op, UINT type, UINT lead, const CglWord* leading, UINT count, const CglWord* values);
void CglSendFloats(UINT op, UINT count, const GLfloat* values);

#endif
