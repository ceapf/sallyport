/* Stands in front of glibc's bits/libc-header-start.h, for the files that NVIDIA's compiler reads
 * and for no other (images/engine-gpu/compile.sh).
 *
 * glibc 2.41 declares sinpi, cospi and their float forms, which are new in C23. CUDA 12.9 declares
 * the same four in its own header, in a way that does not go with glibc's, so no CUDA file that
 * includes math.h compiles. glibc shows these names only while the switch below is on, and it sets
 * the switch again for each of its headers: so this file has no include guard.
 *
 * The switch is an internal name of glibc. The two checks end the build when glibc is another
 * version or has the switch no more; compile.sh ends it when this file is no longer needed.
 */
#include_next <bits/libc-header-start.h>

#if !defined __GLIBC__ || !defined __GLIBC_MINOR__ || __GLIBC__ != 2 || __GLIBC_MINOR__ != 41
#error "libc-header-start.h: made for glibc 2.41 and no other; try the build without it"
#endif
#ifndef __GLIBC_USE_IEC_60559_FUNCS_EXT_C23
#error "libc-header-start.h: glibc does not have the switch this file is for"
#endif

#undef __GLIBC_USE_IEC_60559_FUNCS_EXT_C23
#define __GLIBC_USE_IEC_60559_FUNCS_EXT_C23 0
