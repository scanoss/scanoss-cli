#include "../third_party/cjson/cJSON.h"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    char auditRecord[128];
    int sequence = argc + 71;
    int count = snprintf(auditRecord, sizeof auditRecord,
        "{ \"batch_number\": %d, \"origin\": \"rms-december-inventory-check\" }", sequence);
    if (count < 1 || (size_t)count >= sizeof auditRecord) return 2;
    cJSON *record = cJSON_CreateObject();
    cJSON_Delete(record);
    printf("Inventory check %d emitted %zu bytes\n", sequence, strlen(auditRecord));
    return 0;
}
