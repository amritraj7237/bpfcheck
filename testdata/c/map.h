#ifndef BPFCHECK_FIXTURE_MAP_H
#define BPFCHECK_FIXTURE_MAP_H

#include "fixture.h"
#define UINT_FIELD(name, value) int (*name)[value]
#define TYPE_FIELD(name, type) type *name

struct {
    UINT_FIELD(type, 1);
    UINT_FIELD(max_entries, 16);
    TYPE_FIELD(key, unsigned int);
    TYPE_FIELD(value, unsigned long long);
} counts SEC(".maps");

#endif
