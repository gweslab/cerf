#ifndef CGL_CHANNEL_H
#define CGL_CHANNEL_H

#include "cgl.h"

BOOL        CglChannelOpen(void);
BOOL        CglChannelReady(void);
DWORD       CglRefreshRate(void);
void        CglChannelLockInit(void);
void        CglLock(void);
void        CglUnlock(void);

void        CglOp(UINT op, UINT type, UINT count, const CglWord* args);
void        CglOp0(UINT op);
void        CglOp1(UINT op, UINT type, CglWord a);
void        CglOp2(UINT op, UINT type, CglWord a, CglWord b);
void        CglOp3(UINT op, UINT type, CglWord a, CglWord b, CglWord c);
void        CglOp4(UINT op, UINT type, CglWord a, CglWord b, CglWord c, CglWord d);

void        CglData(const void* bytes, UINT length);
void        CglDataStrided(const BYTE* base, UINT element, UINT stride, UINT count);
const BYTE* CglSubmit(void);
void        CglWaitIdle(void);
CglWord     CglReplyWord(const BYTE* reply, UINT index);
UINT        CglReplyBytes(void);

#endif
