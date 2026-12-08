/* Links libidbparser and checks the C API on one database: reads, errors, an edit round trip, leaks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "idbparser.h"

static int failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "%s:%d: %s failed: %s\n", __FILE__, __LINE__, #cond,       \
                    idb_last_error());                                                 \
            failures++;                                                                \
        }                                                                              \
    } while (0)

static long get_rss_kib(void)
{
    long pages = 0, resident = 0;
    FILE *f = fopen("/proc/self/statm", "r");
    if (f == NULL)
        return -1;
    if (fscanf(f, "%ld %ld", &pages, &resident) != 2)
        resident = -1;
    fclose(f);
    return resident * (sysconf(_SC_PAGESIZE) / 1024);
}

static void read_all(const char *path)
{
    idb_db *db = NULL;
    idb_cursor *cursor = NULL;
    idb_btree_cursor *btree = NULL;
    CHECK(idb_open(path, NULL, &db) == IDB_OK);

    idb_info info;
    CHECK(idb_get_info(db, &info) == IDB_OK);
    char *processor = NULL;
    CHECK(idb_get_info_string(db, IDB_STR_PROCESSOR, &processor) == IDB_OK);
    idb_free(processor);

    idb_segment segment;
    CHECK(idb_segments(db, &cursor) == IDB_OK);
    while (idb_segments_next(cursor, &segment) == IDB_OK)
        ;
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    idb_function function;
    CHECK(idb_functions(db, 1, &cursor) == IDB_OK);
    while (idb_functions_next(cursor, &function) == IDB_OK)
        ;
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    uint64_t ea;
    const char *name;
    CHECK(idb_names(db, 0, &cursor) == IDB_OK);
    while (idb_names_next(cursor, &ea, &name) == IDB_OK)
        ;
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    idb_type type;
    CHECK(idb_types(db, &cursor) == IDB_OK);
    while (idb_types_next(cursor, &type) == IDB_OK)
        ;
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    const uint8_t *key, *value;
    size_t key_length, value_length;
    CHECK(idb_btree_cursor_open(db, &btree) == IDB_OK);
    CHECK(idb_btree_first(btree) == IDB_OK);
    CHECK(idb_btree_record(btree, &key, &key_length, &value, &value_length) == IDB_OK);
    CHECK(idb_btree_cursor_free(btree) == IDB_OK);

    CHECK(idb_close(db) == IDB_OK);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: smoke <database> <output dir> [cycles]\n");
        return 2;
    }
    const char *path = argv[1];
    int cycles = argc > 3 ? atoi(argv[3]) : 0;
    printf("idbparser %s\n", idb_version());

    idb_db *db = NULL;
    CHECK(idb_open("/nonexistent/x.i64", NULL, &db) == IDB_ERR_IO);
    CHECK(db == NULL);
    CHECK(strlen(idb_last_error()) > 0);
    CHECK(idb_close((idb_db *)(uintptr_t)0x12345) == IDB_ERR_HANDLE);

    idb_open_options options = {-1, 0, NULL, NULL};
    CHECK(idb_open(path, &options, &db) == IDB_OK);

    idb_info info;
    CHECK(idb_get_info(db, &info) == IDB_OK);
    char *processor = NULL;
    CHECK(idb_get_info_string(db, IDB_STR_PROCESSOR, &processor) == IDB_OK);
    printf("processor %s, word size %d, root node 0x%llx\n", processor, info.word_size,
           (unsigned long long)info.root_node_id);
    idb_free(processor);

    idb_cursor *cursor = NULL;
    idb_segment segment;
    int segments = 0;
    CHECK(idb_segments(db, &cursor) == IDB_OK);
    while (idb_segments_next(cursor, &segment) == IDB_OK)
        segments++;
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    idb_function function;
    int functions = 0;
    uint64_t first_function = 0;
    CHECK(idb_functions(db, 0, &cursor) == IDB_OK);
    while (idb_functions_next(cursor, &function) == IDB_OK) {
        if (functions++ == 0)
            first_function = function.start;
    }
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    uint64_t name_count = 0;
    CHECK(idb_name_count(db, &name_count) == IDB_OK);
    printf("%d segments, %d functions, %llu names\n", segments, functions, (unsigned long long)name_count);
    CHECK(segments > 0 && functions > 0);

    uint64_t root = 0, value = 0;
    CHECK(idb_netnode_find(db, "Root Node", &root) == IDB_OK);
    CHECK(root == info.root_node_id);
    CHECK(idb_netnode_get_altval(db, root, 'A', 0x12345678, &value) == IDB_NOT_FOUND);

    /* Edit, write, reopen. */
    CHECK(idb_set_name(db, first_function, "smoke_renamed") == IDB_OK);
    CHECK(idb_set_comment(db, first_function, "from smoke.c", 0) == IDB_OK);
    char out[4096];
    snprintf(out, sizeof out, "%s/smoke-copy.i64", argv[2]);
    unlink(out);
    CHECK(idb_write(db, out, NULL) == IDB_OK);

    /* A cursor outlives its database: calls fail instead of reading unmapped memory. */
    CHECK(idb_segments(db, &cursor) == IDB_OK);
    CHECK(idb_close(db) == IDB_OK);
    CHECK(idb_segments_next(cursor, &segment) == IDB_ERR_STATE);
    CHECK(idb_cursor_free(cursor) == IDB_OK);
    CHECK(idb_close(db) == IDB_ERR_HANDLE);

    CHECK(idb_open(out, NULL, &db) == IDB_OK);
    char *text = NULL;
    CHECK(idb_get_name(db, first_function, &text) == IDB_OK);
    CHECK(text != NULL && strcmp(text, "smoke_renamed") == 0);
    idb_free(text);
    CHECK(idb_get_comment(db, first_function, 0, &text) == IDB_OK);
    CHECK(text != NULL && strcmp(text, "from smoke.c") == 0);
    idb_free(text);
    CHECK(idb_close(db) == IDB_OK);
    unlink(out);

    if (cycles > 0) {
        long before = 0;
        for (int i = 0; i < cycles; i++) {
            read_all(path);
            if (i == cycles / 10)
                before = get_rss_kib();
        }
        long after = get_rss_kib();
        printf("rss after %d cycles: %ld KiB, after %d: %ld KiB\n", cycles / 10 + 1, before, cycles, after);
        CHECK(after - before < 8 * 1024);
    }

    printf(failures == 0 ? "ok\n" : "%d failures\n", failures);
    return failures == 0 ? 0 : 1;
}
