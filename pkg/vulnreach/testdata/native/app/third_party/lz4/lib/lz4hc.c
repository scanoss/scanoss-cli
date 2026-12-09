static int read_byte(const char* p) { return p[1]; }

int LZ4_compress_HC(const char* src, char* dst, int n) { dst[0] = (char)read_byte(src); return n; }
