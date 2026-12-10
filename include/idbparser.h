/* IdbParser C API. Ownership and threading rules are in bindings/README.md. */
#ifndef IDBPARSER_H
#define IDBPARSER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* cdef begin */

typedef int32_t idb_status;
#define IDB_OK 0
#define IDB_END 1
#define IDB_NOT_FOUND 2
#define IDB_ERR_ARGUMENT 3
#define IDB_ERR_HANDLE 4
#define IDB_ERR_IO 5
#define IDB_ERR_FORMAT 6
#define IDB_ERR_UNSUPPORTED 7
#define IDB_ERR_STATE 8
#define IDB_ERR_INTERNAL 9

typedef struct idb_db idb_db;
typedef struct idb_cursor idb_cursor;
typedef struct idb_btree_cursor idb_btree_cursor;

/* Library */

const char *idb_version(void);
const char *idb_last_error(void);
void idb_free(void *memory);

/* Open, close, write */

typedef struct idb_open_options {
    int64_t in_memory_limit;       /* < 0: default */
    int64_t page_release_interval; /* < 0: default, 0: never release */
    const char *temp_directory;    /* NULL: system temp folder */
    const char *til_directory;     /* NULL: no base TILs */
} idb_open_options;

#define IDB_COMPRESSION_KEEP -1
#define IDB_COMPRESSION_NONE 0
#define IDB_COMPRESSION_ZLIB 2
#define IDB_COMPRESSION_ZSTD 3

typedef struct idb_write_options {
    int32_t compression; /* IDB_COMPRESSION_* */
    int32_t zlib_level;  /* < 0: default */
    int32_t zstd_level;  /* < 0: default */
    uint8_t reencode;
    uint8_t rebuild_id0;
} idb_write_options;

idb_status idb_open(const char *path, const idb_open_options *options, idb_db **db);
idb_status idb_close(idb_db *db);
idb_status idb_write(idb_db *db, const char *path, const idb_write_options *options);

/* Cursors over segments, functions, names, comments, local types and netnode records */

idb_status idb_cursor_free(idb_cursor *cursor);

/* Database info */

#define IDB_HAS_IMAGE_BASE 0x1
#define IDB_HAS_INPUT_SIZE 0x2
#define IDB_HAS_INPUT_CRC32 0x4
#define IDB_HAS_DB_VERSION 0x8
#define IDB_HAS_CREATION_TIME 0x10
#define IDB_HAS_MIN_EA 0x20
#define IDB_HAS_MAX_EA 0x40
#define IDB_HAS_START_EA 0x80
#define IDB_HAS_MAIN_EA 0x100
#define IDB_HAS_LFLAGS 0x200

typedef struct idb_info {
    uint64_t root_node_id;
    uint64_t image_base;
    uint64_t input_file_size;
    uint64_t database_version;
    uint64_t creation_time;
    uint64_t min_ea;
    uint64_t max_ea;
    uint64_t start_ea;
    uint64_t main_ea;
    uint64_t net_delta;
    uint32_t input_crc32;
    uint32_t lflags;
    uint32_t present; /* IDB_HAS_* */
    int32_t app_bitness;
    int32_t word_size;
    uint16_t info_version;
    uint16_t header_version;
    uint8_t is_big_endian;
} idb_info;

#define IDB_STR_PATH 0
#define IDB_STR_PROCESSOR 1
#define IDB_STR_IDA_VERSION 2
#define IDB_STR_INPUT_PATH 3
#define IDB_STR_FILE_FORMAT 4
#define IDB_STR_INPUT_MD5 5
#define IDB_STR_INPUT_SHA256 6

idb_status idb_get_info(idb_db *db, idb_info *info);
idb_status idb_get_info_string(idb_db *db, int32_t which, char **text);

/* Segments */

typedef struct idb_segment {
    uint64_t start;
    uint64_t end;
    uint64_t name_id;
    uint64_t class_id;
    uint64_t org_base;
    uint64_t selector;
    uint32_t flags;
    uint32_t align;
    uint32_t combination;
    uint32_t permissions;
    uint32_t bitness;
    uint32_t type;
    uint32_t color;
    int32_t address_bits;
    const char *name;
    const char *class_name;
} idb_segment;

idb_status idb_segments(idb_db *db, idb_cursor **cursor);
idb_status idb_segments_next(idb_cursor *cursor, idb_segment *segment);
idb_status idb_find_segment(idb_db *db, uint64_t ea, idb_segment *segment);
idb_status idb_add_segment(idb_db *db, uint64_t start, uint64_t end, const char *name, const char *class_name,
                           uint32_t permissions, int32_t bitness /* < 0: from the database */);
idb_status idb_delete_segment(idb_db *db, uint64_t start);
idb_status idb_set_segment_name(idb_db *db, uint64_t start, const char *name);
idb_status idb_set_segment_class(idb_db *db, uint64_t start, const char *class_name);
idb_status idb_set_segment_permissions(idb_db *db, uint64_t start, uint32_t permissions);
idb_status idb_set_segment_alignment(idb_db *db, uint64_t start, uint32_t align);
idb_status idb_set_segment_combination(idb_db *db, uint64_t start, uint32_t combination);
idb_status idb_set_segment_color(idb_db *db, uint64_t start, uint32_t color);
idb_status idb_set_segment_bitness(idb_db *db, uint64_t start, uint32_t bitness);
idb_status idb_set_segment_start(idb_db *db, uint64_t start, uint64_t new_start);
idb_status idb_set_segment_end(idb_db *db, uint64_t start, uint64_t end);
idb_status idb_set_segment_register(idb_db *db, uint64_t start, int32_t reg, uint64_t value);

/* Functions */

#define IDB_FUNC_TAIL 0x8000
#define IDB_FUNC_DEFAULT_FLAGS 0x4200

typedef struct idb_function {
    uint64_t start;
    uint64_t end;
    uint64_t flags; /* IDB_FUNC_* and the other IDA function flags */
    uint64_t owner; /* tails: the owning function */
    uint64_t frame_node;
    uint64_t frame_size;
    uint64_t args_size;
    uint32_t color;
    uint16_t saved_regs_size;
    uint16_t tail_count;
    uint8_t is_tail;
    const char *name; /* NULL when the start has no name */
} idb_function;

idb_status idb_functions(idb_db *db, int32_t include_tails, idb_cursor **cursor);
idb_status idb_functions_next(idb_cursor *cursor, idb_function *function);
idb_status idb_find_function(idb_db *db, uint64_t ea, idb_function *function);
idb_status idb_find_function_chunk(idb_db *db, uint64_t ea, idb_function *function);
/* Fills up to capacity tails and sets *count to the number of tails. Tail names are NULL. */
idb_status idb_get_function_tails(idb_db *db, uint64_t start, idb_function *tails, size_t capacity, size_t *count);
idb_status idb_get_function_comment(idb_db *db, uint64_t start, int32_t repeatable, char **text);
idb_status idb_set_function_comment(idb_db *db, uint64_t start, const char *text /* NULL deletes */, int32_t repeatable);
idb_status idb_create_function(idb_db *db, uint64_t start, uint64_t end, uint64_t flags);
idb_status idb_delete_function(idb_db *db, uint64_t start);
idb_status idb_set_function_end(idb_db *db, uint64_t start, uint64_t end);
idb_status idb_set_function_flags(idb_db *db, uint64_t start, uint64_t flags);
idb_status idb_append_function_tail(idb_db *db, uint64_t start, uint64_t tail_start, uint64_t tail_end);
idb_status idb_remove_function_tail(idb_db *db, uint64_t start, uint64_t tail_start);
idb_status idb_set_tail_owner(idb_db *db, uint64_t tail_start, uint64_t owner);

/* Names */

idb_status idb_names(idb_db *db, uint64_t first, idb_cursor **cursor);
idb_status idb_names_next(idb_cursor *cursor, uint64_t *ea, const char **name);
idb_status idb_name_count(idb_db *db, uint64_t *count);
idb_status idb_get_name(idb_db *db, uint64_t ea, char **name);
idb_status idb_get_address(idb_db *db, const char *name, uint64_t *ea);
idb_status idb_set_name(idb_db *db, uint64_t ea, const char *name);
idb_status idb_delete_name(idb_db *db, uint64_t ea);

/* Comments */

#define IDB_COMMENT_REGULAR 0
#define IDB_COMMENT_REPEATABLE 1
#define IDB_COMMENT_ANTERIOR 2
#define IDB_COMMENT_POSTERIOR 3

typedef struct idb_comment {
    uint64_t address;
    int32_t kind; /* IDB_COMMENT_* */
    int32_t line; /* extra lines: line number, else 0 */
    const char *text;
} idb_comment;

idb_status idb_comments(idb_db *db, uint64_t first, idb_cursor **cursor);
idb_status idb_comments_next(idb_cursor *cursor, idb_comment *comment);
idb_status idb_get_comment(idb_db *db, uint64_t ea, int32_t repeatable, char **text);
idb_status idb_set_comment(idb_db *db, uint64_t ea, const char *text /* NULL deletes */, int32_t repeatable);
/* Lines joined by '\n'. */
idb_status idb_get_extra_lines(idb_db *db, uint64_t ea, int32_t posterior, char **text);
idb_status idb_set_extra_lines(idb_db *db, uint64_t ea, int32_t posterior, const char *const *lines, size_t count);

/* Items and flags */

#define IDB_DATA_BYTE 0
#define IDB_DATA_WORD 1
#define IDB_DATA_DWORD 2
#define IDB_DATA_QWORD 3
#define IDB_DATA_TBYTE 4
#define IDB_DATA_OWORD 7
#define IDB_DATA_FLOAT 8
#define IDB_DATA_DOUBLE 9

idb_status idb_get_flags(idb_db *db, uint64_t ea, uint32_t *flags);
idb_status idb_get_item(idb_db *db, uint64_t ea, uint64_t *head, uint64_t *end);
idb_status idb_undefine(idb_db *db, uint64_t ea, uint64_t count);
idb_status idb_create_data(idb_db *db, uint64_t ea, uint64_t size, uint32_t data_type);
idb_status idb_set_operand_type(idb_db *db, uint64_t ea, int32_t operand, uint32_t operand_type);

/* Local types */

typedef struct idb_type {
    uint64_t ordinal;
    int64_t size; /* -1: unknown */
    uint32_t flags;
    int32_t index;
    const char *name;
    const char *declaration; /* NULL when the type cannot be decoded */
    const char *comment;
    const uint8_t *type_string;
    size_t type_string_length;
    const uint8_t *field_names;
    size_t field_names_length;
    const uint8_t *field_comments;
    size_t field_comments_length;
} idb_type;

idb_status idb_types(idb_db *db, idb_cursor **cursor);
idb_status idb_types_next(idb_cursor *cursor, idb_type *type);
idb_status idb_type_count(idb_db *db, uint32_t *count);
idb_status idb_find_type(idb_db *db, const char *name, uint64_t *ordinal);
idb_status idb_print_type(idb_db *db, uint64_t ordinal, char **declaration);
idb_status idb_add_type(idb_db *db, const char *name, const uint8_t *type_string, size_t type_string_length,
                        const uint8_t *field_names, size_t field_names_length, const uint8_t *field_comments,
                        size_t field_comments_length, const char *comment, uint64_t *ordinal);
idb_status idb_replace_type(idb_db *db, uint64_t ordinal, const char *name, const uint8_t *type_string,
                            size_t type_string_length, const uint8_t *field_names, size_t field_names_length,
                            const uint8_t *field_comments, size_t field_comments_length, const char *comment);
idb_status idb_rename_type(idb_db *db, uint64_t ordinal, const char *name);
idb_status idb_delete_type(idb_db *db, uint64_t ordinal);
idb_status idb_set_type_alias(idb_db *db, uint64_t source, uint64_t target);
/* Parses C declarations; parse errors are IDB_ERR_FORMAT with "line:column: message" in idb_last_error.
   idb_parse_decl returns the last type the text declares, encoded as idb_add_type takes it; db may be
   NULL (then names are not looked up and argument locations are refused). Free the outputs with idb_free. */
idb_status idb_parse_decl(idb_db *db, const char *text, char **name, uint8_t **type_string, size_t *type_string_length,
                          uint8_t **field_names, size_t *field_names_length, uint8_t **field_comments,
                          size_t *field_comments_length);
/* Adds every type the declarations declare as a local type, in order; free the ordinals with idb_free. */
idb_status idb_types_add_decl(idb_db *db, const char *text, uint64_t **ordinals, size_t *count);

/* Entry points and imports. Strings stay valid until the cursor's next call. */

typedef struct idb_entry_point {
    uint64_t ordinal; /* export ordinal, or the address when the entry has none */
    uint64_t address;
    const char *name;
    const char *forwarder; /* NULL when absent */
} idb_entry_point;

idb_status idb_entry_points(idb_db *db, idb_cursor **cursor);
idb_status idb_entry_points_next(idb_cursor *cursor, idb_entry_point *entry);

typedef struct idb_import {
    uint64_t address;
    uint64_t ordinal; /* imports by ordinal, else 0 */
    int32_t module_index;
    const char *module;
    const char *name; /* NULL for imports by ordinal */
} idb_import;

/* One record per imported item, module by module. */
idb_status idb_imports(idb_db *db, idb_cursor **cursor);
idb_status idb_imports_next(idb_cursor *cursor, idb_import *item);

/* Standalone .til files. Cursors from idb_til_types are read with idb_types_next. */

typedef struct idb_til idb_til;

typedef struct idb_til_info {
    uint32_t format;
    uint32_t flags;
    uint32_t type_count;
    uint32_t symbol_count;
    uint32_t macro_count;
    uint32_t next_ordinal;
    int32_t pointer_size;
} idb_til_info;

/* til_directory (may be NULL): folder with the base TILs the file names. Missing ones are skipped. */
idb_status idb_til_open(const char *path, const char *til_directory, idb_til **til);
idb_status idb_til_close(idb_til *til);
idb_status idb_til_get_info(idb_til *til, idb_til_info *info);
idb_status idb_til_get_description(idb_til *til, char **text);
idb_status idb_til_types(idb_til *til, idb_cursor **cursor);
idb_status idb_til_find_type(idb_til *til, const char *name, uint64_t *ordinal);
idb_status idb_til_print_type(idb_til *til, uint64_t ordinal, char **declaration);

/* Netnodes. A tag is the key byte after the node id: 'A' alt, 'S' sup, 'H' hash, 'V' value, 'N' name. */

typedef struct idb_netnode_record {
    uint8_t tag;
    uint8_t has_index;
    uint64_t index; /* when has_index */
    const uint8_t *subkey;
    size_t subkey_length;
    const uint8_t *value;
    size_t value_length;
} idb_netnode_record;

idb_status idb_netnode_find(idb_db *db, const char *name, uint64_t *node);
idb_status idb_netnode_create(idb_db *db, const char *name /* NULL: unnamed */, uint64_t *node);
idb_status idb_netnode_delete(idb_db *db, uint64_t node);
idb_status idb_netnode_get_name(idb_db *db, uint64_t node, char **name);
idb_status idb_netnode_set_name(idb_db *db, uint64_t node, const char *name /* NULL deletes */);
idb_status idb_netnode_get_value(idb_db *db, uint64_t node, uint8_t **value, size_t *length);
idb_status idb_netnode_set_value(idb_db *db, uint64_t node, const uint8_t *value, size_t length);
idb_status idb_netnode_delete_value(idb_db *db, uint64_t node);
idb_status idb_netnode_get_altval(idb_db *db, uint64_t node, uint8_t tag, uint64_t index, uint64_t *value);
idb_status idb_netnode_set_altval(idb_db *db, uint64_t node, uint8_t tag, uint64_t index, uint64_t value);
idb_status idb_netnode_get_supval(idb_db *db, uint64_t node, uint8_t tag, uint64_t index, uint8_t **value, size_t *length);
idb_status idb_netnode_set_supval(idb_db *db, uint64_t node, uint8_t tag, uint64_t index, const uint8_t *value, size_t length);
/* Deletes a sup or alt value. */
idb_status idb_netnode_delete_supval(idb_db *db, uint64_t node, uint8_t tag, uint64_t index);
idb_status idb_netnode_get_hashval(idb_db *db, uint64_t node, uint8_t tag, const uint8_t *key, size_t key_length,
                                   uint8_t **value, size_t *length);
idb_status idb_netnode_set_hashval(idb_db *db, uint64_t node, uint8_t tag, const uint8_t *key, size_t key_length,
                                   const uint8_t *value, size_t length);
idb_status idb_netnode_delete_hashval(idb_db *db, uint64_t node, uint8_t tag, const uint8_t *key, size_t key_length);
idb_status idb_netnode_get_blob(idb_db *db, uint64_t node, uint8_t tag, uint64_t start, uint8_t **value, size_t *length);
idb_status idb_netnode_set_blob(idb_db *db, uint64_t node, uint8_t tag, uint64_t start, const uint8_t *value, size_t length);
idb_status idb_netnode_delete_blob(idb_db *db, uint64_t node, uint8_t tag, uint64_t start);
/* Records of one node in key order; tag 0 walks every tag. */
idb_status idb_netnode_records(idb_db *db, uint64_t node, uint8_t tag, idb_cursor **cursor);
idb_status idb_netnode_records_next(idb_cursor *cursor, idb_netnode_record *record);

/* ID0 B-tree. idb_btree_record pointers stay valid until its next call or idb_btree_cursor_free. */

#define IDB_SEEK_EQUAL 0
#define IDB_SEEK_GREATER_OR_EQUAL 1
#define IDB_SEEK_GREATER 2
#define IDB_SEEK_LESS_OR_EQUAL 3
#define IDB_SEEK_LESS 4

idb_status idb_btree_record_count(idb_db *db, uint64_t *count);
idb_status idb_btree_get(idb_db *db, const uint8_t *key, size_t key_length, uint8_t **value, size_t *length);
idb_status idb_btree_cursor_open(idb_db *db, idb_btree_cursor **cursor);
idb_status idb_btree_cursor_free(idb_btree_cursor *cursor);
idb_status idb_btree_first(idb_btree_cursor *cursor);
idb_status idb_btree_last(idb_btree_cursor *cursor);
idb_status idb_btree_next(idb_btree_cursor *cursor);
idb_status idb_btree_prev(idb_btree_cursor *cursor);
idb_status idb_btree_seek(idb_btree_cursor *cursor, const uint8_t *key, size_t key_length, int32_t mode);
idb_status idb_btree_record(idb_btree_cursor *cursor, const uint8_t **key, size_t *key_length, const uint8_t **value,
                            size_t *value_length);

/* Types and switches at addresses */

/* One-line declaration with usercall argument locations; IDB_NOT_FOUND when the address has no type. */
idb_status idb_print_address_type(idb_db *db, uint64_t ea, char **declaration);
/* Stored type string and field names (no trailing NUL in the lengths); free both with idb_free. */
idb_status idb_get_address_type_bytes(idb_db *db, uint64_t ea, uint8_t **type_string, size_t *type_string_length,
                                      uint8_t **field_names, size_t *field_names_length);

typedef struct idb_switch_info {
    uint64_t jump_table;
    uint64_t values; /* low case, or the values table when sparse */
    uint64_t default_jump; /* UINT64_MAX when absent */
    uint64_t start_address; /* UINT64_MAX when absent */
    int64_t indirect_low_case;
    uint64_t element_base;
    uint64_t custom;
    uint64_t expression_address; /* UINT64_MAX when absent */
    uint32_t flags;
    int32_t case_count;
    int32_t jump_case_count;
    int32_t reg;
    int32_t version;
    uint32_t mark_count;
    int32_t element_size;
    int32_t value_element_size;
    int32_t shift;
    uint8_t register_data_type;
} idb_switch_info;

idb_status idb_get_switch_info(idb_db *db, uint64_t ea, idb_switch_info *info);
/* Fills up to capacity marks and sets *count to the number of marks. */
idb_status idb_get_switch_marks(idb_db *db, uint64_t ea, uint64_t *marks, size_t capacity, size_t *count);

/* cdef end */

#ifdef __cplusplus
}
#endif

#endif
