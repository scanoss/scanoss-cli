#include "lz4.h"

static int read_byte(const char* p) { return p[0]; }

static int LZ4_decompress_generic(const char* src, char* dst, int srcSize, int dstCapacity) {
	dst[0] = (char)read_byte(src);
	return srcSize < dstCapacity ? srcSize : dstCapacity;
}

int LZ4_decompress_safe(const char* src, char* dst, int compressedSize, int dstCapacity) {
	return LZ4_decompress_generic(src, dst, compressedSize, dstCapacity);
}

int LZ4_compressBound(int inputSize) { return inputSize + inputSize / 255 + 16; }
