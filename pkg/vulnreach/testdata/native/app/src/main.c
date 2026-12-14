#include <stdio.h>

int unpack(const char* src, char* dst);

int main(void) {
	char dst[64];
	return unpack("frame", dst);
}
