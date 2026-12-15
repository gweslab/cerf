#ifndef CGL_QUERY_H
#define CGL_QUERY_H

#include "cgl.h"

#define CGL_MAX_QUERY_VALUES 64u

UINT CglQueryValues(UINT op, UINT lead, const CglWord* leading, UINT value_type, CglWord* out, UINT capacity);

#endif
