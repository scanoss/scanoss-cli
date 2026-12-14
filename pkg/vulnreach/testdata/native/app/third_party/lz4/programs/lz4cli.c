int LZ4_decompress_safe(const char* src, char* dst, int compressedSize, int dstCapacity);

int main(int argc, char** argv) {
	char dst[16];
	return LZ4_decompress_safe(argv[0], dst, argc, 16);
}
