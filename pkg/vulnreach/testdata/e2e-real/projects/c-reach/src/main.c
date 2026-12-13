#include "third_party/cjson/cJSON.h"
int main(void) {
    char buf[] = "{ /* comment */ \"k\": \"v\" }";
    cJSON_Minify(buf);
    return 0;
}
