#ifndef GUARD_ENROLLMENT_H
#define GUARD_ENROLLMENT_H

#include <stddef.h>
#include <stdint.h>

namespace GuardEnrollment {
enum Result { Denied, Committed, StorageError };

Result Bind(const char *database, uint64_t authenticatedNode, uint64_t fabric, uint64_t service,
            const char *account, size_t accountLength, const uint8_t *token, size_t tokenLength);
}
#endif
