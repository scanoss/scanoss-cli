#include "../../third_party/lz4/lib/lz4.h"

int unpack(const char* src, char* dst) {
	return LZ4_decompress_safe(src, dst, 5, 64);
}
