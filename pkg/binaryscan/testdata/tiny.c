/* Small inputs for the golden tests. Rebuild with:
   gcc -O2 -fno-stack-protector -fcf-protection=none -c tiny.c -o tiny.o
   gcc -O2 -fno-stack-protector -fcf-protection=none -no-pie tiny.c -o tiny
   strip tiny
   ar rcs tiny.a tiny.o */
#include <stdio.h>
#include <string.h>

unsigned int tiny_mix(const unsigned char *p, unsigned long n) {
	unsigned int h = 2166136261u;
	for (unsigned long i = 0; i < n; i++) {
		h ^= p[i];
		h *= 16777619u;
		h = (h << 5) | (h >> 27);
		if (h == 0x12345u)
			h += 7;
	}
	return h ^ (h >> 13);
}

int tiny_table(int x) {
	static const int t[16] = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
	int s = 0;
	for (int i = 0; i < 16; i++)
		s += t[(i + x) & 15] * (i + 1);
	if (s > 1000)
		s -= 999;
	return s * 31 + x;
}

#ifndef OBJ_ONLY
int main(int argc, char **argv) {
	char buf[64];
	snprintf(buf, sizeof buf, "tiny %d", argc);
	printf("%u %d\n", tiny_mix((const unsigned char *)buf, strlen(buf)), tiny_table(argc));
	return 0;
}
#endif
