#ifndef LZ4_H
#define LZ4_H
int LZ4_decompress_safe(const char* src, char* dst, int compressedSize, int dstCapacity);
int LZ4_compressBound(int inputSize);
#endif
