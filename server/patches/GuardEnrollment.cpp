#include "GuardEnrollment.h"

#include <inttypes.h>
#include <stdio.h>
#include <openssl/sha.h>
#include <sqlite3.h>

namespace GuardEnrollment {

Result Bind(const char *database, uint64_t authenticatedNode, uint64_t fabric, uint64_t service,
            const char *account, size_t accountLength, const uint8_t *token, size_t tokenLength)
{
    if (!database || !*database || !account || !accountLength || accountLength > 128 ||
        !authenticatedNode || !fabric || !service || !token || tokenLength != 64)
        return Denied;

    // A retry with the same authenticated identity and token acknowledges the
    // existing association without changing its timestamp or creating a new one.
    const char *sql =
        "UPDATE enrollment SET bound_at=coalesce(bound_at,CAST(strftime('%s','now') AS INTEGER)) "
        "WHERE node=?1 AND fabric=?2 AND service=?3 AND account=?4 AND digest=?5 "
        "AND (bound_at IS NOT NULL OR expires_at>CAST(strftime('%s','now') AS INTEGER))";
    char nodeId[17], fabricId[17], serviceId[17];
    snprintf(nodeId, sizeof(nodeId), "%016" PRIx64, authenticatedNode);
    snprintf(fabricId, sizeof(fabricId), "%016" PRIx64, fabric);
    snprintf(serviceId, sizeof(serviceId), "%016" PRIx64, service);
    unsigned char digest[SHA256_DIGEST_LENGTH];
    if (!SHA256(token, tokenLength, digest))
        return StorageError;

    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    Result result = StorageError;
    if (sqlite3_open_v2(database, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK &&
        sqlite3_busy_timeout(db, 1500) == SQLITE_OK &&
        sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 1, nodeId, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 2, fabricId, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 3, serviceId, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 4, account, static_cast<int>(accountLength), SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_blob(stmt, 5, digest, sizeof(digest), SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE)
        result = sqlite3_changes(db) == 1 ? Committed : Denied;

    if (sqlite3_finalize(stmt) != SQLITE_OK || !db || sqlite3_get_autocommit(db) == 0)
        result = StorageError;
    if (sqlite3_close(db) != SQLITE_OK)
        result = StorageError;
    return result;
}
}
