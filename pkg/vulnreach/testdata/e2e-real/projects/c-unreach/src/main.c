#include "third_party/cjson/cJSON.h"
int main(void) {
    cJSON *doc = cJSON_CreateObject();
    cJSON_Delete(doc);
    return 0;
}
