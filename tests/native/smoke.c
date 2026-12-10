/* Links libidbparser and checks the C API on one database: reads, errors, an edit round trip, leaks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#else
#include <unistd.h>
#endif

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

#ifdef _WIN32
static long get_rss_kib(void)
{
    PROCESS_MEMORY_COUNTERS counters;
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof counters))
        return -1;
    return (long)(counters.WorkingSetSize / 1024);
}
#elif defined(__APPLE__)
#include <mach/mach.h>
static long get_rss_kib(void)
{
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) != KERN_SUCCESS)
        return -1;
    return (long)(info.resident_size / 1024);
}
#else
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
#endif

static void read_entries_imports(idb_db *db)
{
    idb_cursor *cursor = NULL;
    idb_entry_point entry;
    CHECK(idb_entry_points(db, &cursor) == IDB_OK);
    while (idb_entry_points_next(cursor, &entry) == IDB_OK)
        ;
    CHECK(idb_cursor_free(cursor) == IDB_OK);

    idb_import item;
    CHECK(idb_imports(db, &cursor) == IDB_OK);
    while (idb_imports_next(cursor, &item) == IDB_OK)
        ;
    CHECK(idb_cursor_free(cursor) == IDB_OK);
}

/* Returns the number of types. */
static int read_til(const char *path)
{
    idb_til *til = NULL;
    idb_cursor *cursor = NULL;
    idb_til_info info;
    idb_type type;
    int types = 0;
    CHECK(idb_til_open(path, NULL, &til) == IDB_OK);
    CHECK(idb_til_get_info(til, &info) == IDB_OK);
    char *text = NULL;
    CHECK(idb_til_get_description(til, &text) == IDB_OK);
    idb_free(text);
    CHECK(idb_til_types(til, &cursor) == IDB_OK);
    while (idb_types_next(cursor, &type) == IDB_OK) {
        if (types++ == 0) {
            uint64_t ordinal = 0;
            CHECK(idb_til_find_type(til, type.name, &ordinal) == IDB_OK);
            CHECK(idb_til_print_type(til, type.ordinal, &text) == IDB_OK);
            idb_free(text);
        }
    }
    CHECK(idb_til_close(til) == IDB_OK);
    /* The cursor outlives its TIL. */
    CHECK(idb_types_next(cursor, &type) == IDB_ERR_STATE);
    CHECK(idb_cursor_free(cursor) == IDB_OK);
    CHECK(idb_til_close(til) == IDB_ERR_HANDLE);
    CHECK((int64_t)info.type_count == types);
    return types;
}

static void read_all(const char *path, const char *til_path)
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

    read_entries_imports(db);
    CHECK(idb_close(db) == IDB_OK);
    if (til_path != NULL)
        read_til(til_path);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: smoke <database> <output dir> [cycles] [til file]\n");
        return 2;
    }
    const char *path = argv[1];
    int cycles = argc > 3 ? atoi(argv[3]) : 0;
    const char *til_path = argc > 4 ? argv[4] : NULL;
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

    idb_function tails[64];
    size_t tail_count = 0;
    CHECK(idb_get_function_tails(db, first_function, tails, 64, &tail_count) == IDB_OK);
    read_entries_imports(db);
    if (til_path != NULL)
        CHECK(read_til(til_path) > 0);

    uint64_t root = 0, value = 0;
    CHECK(idb_netnode_find(db, "Root Node", &root) == IDB_OK);
    CHECK(root == info.root_node_id);
    CHECK(idb_netnode_get_altval(db, root, 'A', 0x12345678, &value) == IDB_NOT_FOUND);

    /* C declarations. */
    char *decl_name = NULL;
    uint8_t *decl_type = NULL, *decl_fields = NULL, *decl_comments = NULL;
    size_t decl_type_length = 0, decl_fields_length = 0, decl_comments_length = 0;
    CHECK(idb_parse_decl(NULL, "struct smoke_s { int a; };", &decl_name, &decl_type, &decl_type_length, &decl_fields,
                         &decl_fields_length, &decl_comments, &decl_comments_length) == IDB_OK);
    CHECK(strcmp(decl_name, "smoke_s") == 0 && decl_type_length > 0 && decl_fields_length == 2);
    idb_free(decl_name);
    idb_free(decl_type);
    idb_free(decl_fields);
    idb_free(decl_comments);
    CHECK(idb_parse_decl(NULL, "struct {", &decl_name, &decl_type, &decl_type_length, &decl_fields, &decl_fields_length,
                         &decl_comments, &decl_comments_length) == IDB_ERR_FORMAT);
    CHECK(strncmp(idb_last_error(), "1:9:", 4) == 0);
    uint64_t *ordinals = NULL;
    size_t ordinal_count = 0;
    if (idb_types_add_decl(db, "typedef int smoke_t; typedef smoke_t *smoke_p;", &ordinals, &ordinal_count) == IDB_OK) {
        CHECK(ordinal_count == 2);
        idb_free(ordinals);
    }

    /* Edit, write, reopen. */
    CHECK(idb_set_name(db, first_function, "smoke_renamed") == IDB_OK);
    CHECK(idb_set_comment(db, first_function, "from smoke.c", 0) == IDB_OK);
    char out[4096];
    snprintf(out, sizeof out, "%s/smoke-copy.i64", argv[2]);
    remove(out);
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

    idb_switch_info sw;
    uint64_t marks[4];
    size_t mark_count = 0;
    uint8_t *type_string = NULL, *field_names = NULL;
    size_t type_length = 0, names_length = 0;
    char *declaration = NULL;
    CHECK(idb_get_switch_info(db, 0xFFFFFFF0u, &sw) == IDB_NOT_FOUND);
    CHECK(idb_get_switch_marks(db, 0xFFFFFFF0u, marks, 4, &mark_count) == IDB_NOT_FOUND);
    CHECK(idb_print_address_type(db, 0xFFFFFFF0u, &declaration) == IDB_NOT_FOUND);
    CHECK(declaration == NULL);
    CHECK(idb_get_address_type_bytes(db, 0xFFFFFFF0u, &type_string, &type_length, &field_names, &names_length) ==
          IDB_NOT_FOUND);
    if (idb_print_address_type(db, first_function, &declaration) == IDB_OK) {
        CHECK(declaration != NULL && strlen(declaration) > 0);
        idb_free(declaration);
        CHECK(idb_get_address_type_bytes(db, first_function, &type_string, &type_length, &field_names,
                                         &names_length) == IDB_OK);
        CHECK(type_string != NULL && type_length > 0 && type_string[type_length] == 0);
        idb_free(type_string);
        idb_free(field_names);
    }
    CHECK(idb_close(db) == IDB_OK);
    remove(out);

    if (cycles > 0) {
        long before = 0;
        for (int i = 0; i < cycles; i++) {
            read_all(path, til_path);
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
