#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#ifdef _WIN32
#include <windows.h>
#else
#error This utility is intended to be built on Windows.
#endif

#define IMAGE_DIRECTORY_ENTRY_RESOURCE 2
#define IMAGE_RESOURCE_DATA_IS_DIRECTORY 0x80000000u
#define BUILD_CFG_RESOURCE_ID 130u
#define IL2CPP_MAGIC 0xFAB11BAFu

typedef struct {
    uint32_t type_id;
    int      has_type_id;
    char     type_name[64];
    uint32_t name_id;
    int      has_name_id;
} ResourceTraversal;

typedef struct {
    uint32_t type_id;
    int      has_type_id;
    char     type_name[64];
    uint32_t name_id;
    int      has_name_id;
    uint32_t lang_id;
    uint32_t data_rva;
    uint32_t data_size;
    const uint8_t *data;
} ResourceLeaf;

typedef struct {
    const uint8_t *base;
    size_t size;
} ResourceDirContext;

typedef struct {
    const uint8_t *file_data;
    size_t file_size;
    const IMAGE_NT_HEADERS64 *nt64;
    const IMAGE_SECTION_HEADER *sections;
    uint16_t section_count;
    uint32_t resource_rva;
    uint32_t resource_size;
    int is_pe64;
} PEContext;

static void die(const char *message) {
    fprintf(stderr, "%s\n", message);
    exit(1);
}

static void dief(const char *message, const char *path) {
    fprintf(stderr, "%s: %s\n", message, path);
    exit(1);
}

static uint32_t read_u32(const uint8_t *p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

static double now_seconds(void) {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / (double)freq.QuadPart;
}

static uint64_t get_file_size(FILE *fp) {
    if (_fseeki64(fp, 0, SEEK_END) != 0) return 0;
    int64_t pos = _ftelli64(fp);
    if (pos < 0) return 0;
    rewind(fp);
    return (uint64_t)pos;
}

static uint8_t *read_entire_file(const char *path, size_t *out_size) {
    FILE *fp = fopen(path, "rb");
    if (!fp) dief("Failed to open file", path);

    uint64_t size64 = get_file_size(fp);
    if (size64 == 0 || size64 > (uint64_t)SIZE_MAX) {
        fclose(fp);
        die("Invalid file size");
    }

    size_t size = (size_t)size64;
    uint8_t *data = (uint8_t *)malloc(size);
    if (!data) {
        fclose(fp);
        die("Out of memory");
    }

    if (fread(data, 1, size, fp) != size) {
        free(data);
        fclose(fp);
        die("Failed to read file");
    }

    fclose(fp);
    *out_size = size;
    return data;
}

static void write_file(const char *path, const uint8_t *data, size_t size) {
    FILE *fp = fopen(path, "wb");
    if (!fp) dief("Failed to open output file", path);
    if (size && fwrite(data, 1, size, fp) != size) {
        fclose(fp);
        dief("Failed to write output file", path);
    }
    fclose(fp);
}

static const uint8_t *rva_to_ptr(const PEContext *pe, uint32_t rva, size_t need) {
    for (uint16_t i = 0; i < pe->section_count; ++i) {
        const IMAGE_SECTION_HEADER *sec = &pe->sections[i];
        uint32_t va   = sec->VirtualAddress;
        uint32_t span = sec->Misc.VirtualSize > sec->SizeOfRawData
                      ? sec->Misc.VirtualSize
                      : sec->SizeOfRawData;
        if (rva >= va && rva + need <= va + span) {
            uint32_t offset = sec->PointerToRawData + (rva - va);
            if ((size_t)offset + need > pe->file_size) return NULL;
            return pe->file_data + offset;
        }
    }
    return NULL;
}

static void pe_init(PEContext *pe, const uint8_t *file_data, size_t file_size) {
    memset(pe, 0, sizeof(*pe));
    pe->file_data = file_data;
    pe->file_size = file_size;

    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)file_data;
    if (file_size < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE)
        die("Input is not a valid PE (missing MZ)");

    if ((size_t)dos->e_lfanew + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) > file_size)
        die("Invalid PE header offset");

    const uint8_t *nt_ptr = file_data + dos->e_lfanew;
    if (*(const uint32_t *)nt_ptr != IMAGE_NT_SIGNATURE)
        die("Input is not a valid PE (missing PE signature)");

    const IMAGE_FILE_HEADER *file_header = (const IMAGE_FILE_HEADER *)(nt_ptr + sizeof(uint32_t));
    pe->section_count = file_header->NumberOfSections;

    if ((size_t)dos->e_lfanew + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) + file_header->SizeOfOptionalHeader > file_size)
        die("PE optional header is truncated");

    const IMAGE_OPTIONAL_HEADER64 *opt64 = (const IMAGE_OPTIONAL_HEADER64 *)(file_header + 1);
    if (opt64->Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        pe->is_pe64       = 1;
        pe->nt64          = (const IMAGE_NT_HEADERS64 *)nt_ptr;
        pe->resource_rva  = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
        pe->resource_size = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
    } else {
        const IMAGE_OPTIONAL_HEADER32 *opt32 = (const IMAGE_OPTIONAL_HEADER32 *)(file_header + 1);
        if (opt32->Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            die("Unsupported PE optional header");
        pe->is_pe64       = 0;
        pe->resource_rva  = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
        pe->resource_size = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
    }

    pe->sections = (const IMAGE_SECTION_HEADER *)((const uint8_t *)(file_header + 1) + file_header->SizeOfOptionalHeader);
    if (!pe->resource_rva || !pe->resource_size)
        die("PE has no resource directory");
}

static int read_resource_name_ascii(const ResourceDirContext *ctx, uint32_t name_offset, char *out, size_t out_cap) {
    if (out_cap == 0) return 0;
    out[0] = '\0';
    if ((size_t)name_offset + sizeof(uint16_t) > ctx->size) return 0;

    const uint8_t *ptr = ctx->base + name_offset;
    uint16_t length = *(const uint16_t *)ptr;
    ptr += sizeof(uint16_t);

    size_t i;
    for (i = 0; i < length && i + 1 < out_cap; ++i) {
        if ((size_t)(ptr - ctx->base) + i * 2 + 2 > ctx->size) return 0;
        out[i] = (char)ptr[i * 2];
    }
    out[i] = '\0';
    return 1;
}

static int walk_resource_dir(
    const PEContext *pe,
    const ResourceDirContext *ctx,
    uint32_t dir_offset,
    int level,
    ResourceTraversal trav,
    ResourceLeaf *out_leaf)
{
    if ((size_t)dir_offset + sizeof(IMAGE_RESOURCE_DIRECTORY) > ctx->size) return 0;

    const IMAGE_RESOURCE_DIRECTORY *dir = (const IMAGE_RESOURCE_DIRECTORY *)(ctx->base + dir_offset);
    uint32_t count = (uint32_t)dir->NumberOfNamedEntries + (uint32_t)dir->NumberOfIdEntries;
    if ((size_t)dir_offset + sizeof(IMAGE_RESOURCE_DIRECTORY) + count * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > ctx->size)
        return 0;

    const IMAGE_RESOURCE_DIRECTORY_ENTRY *entries = (const IMAGE_RESOURCE_DIRECTORY_ENTRY *)(dir + 1);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t entry_name = entries[i].Name;
        uint32_t entry_data = entries[i].OffsetToData;
        ResourceTraversal cur = trav;

        if (entry_data & IMAGE_RESOURCE_DATA_IS_DIRECTORY) {
            if (level == 0) {
                if (entry_name & IMAGE_RESOURCE_DATA_IS_DIRECTORY) {
                    if (!read_resource_name_ascii(ctx, entry_name & 0x7FFFFFFFu, cur.type_name, sizeof(cur.type_name)))
                        return 0;
                    cur.has_type_id = 0;
                } else {
                    cur.type_id     = entry_name & 0xFFFFu;
                    cur.has_type_id = 1;
                    cur.type_name[0] = '\0';
                }
            } else if (level == 1) {
                if (entry_name & IMAGE_RESOURCE_DATA_IS_DIRECTORY) {
                    cur.has_name_id = 0;
                } else {
                    cur.name_id     = entry_name & 0xFFFFu;
                    cur.has_name_id = 1;
                }
            }

            if (walk_resource_dir(pe, ctx, entry_data & 0x7FFFFFFFu, level + 1, cur, out_leaf))
                return 1;
        } else {
            if ((size_t)(entry_data & 0x7FFFFFFFu) + sizeof(IMAGE_RESOURCE_DATA_ENTRY) > ctx->size)
                return 0;

            const IMAGE_RESOURCE_DATA_ENTRY *data_entry =
                (const IMAGE_RESOURCE_DATA_ENTRY *)(ctx->base + (entry_data & 0x7FFFFFFFu));
            const uint8_t *data_ptr = rva_to_ptr(pe, data_entry->OffsetToData, data_entry->Size);
            if (!data_ptr) return 0;

            uint32_t lang_id = (level == 2 && !(entry_name & IMAGE_RESOURCE_DATA_IS_DIRECTORY))
                             ? (entry_name & 0xFFFFu)
                             : 0u;

            if (cur.type_name[0] != '\0' && strcmp(cur.type_name, "CFG") == 0) {
                if (cur.has_name_id && cur.name_id == BUILD_CFG_RESOURCE_ID) {
                    memset(out_leaf, 0, sizeof(*out_leaf));
                    out_leaf->type_id     = cur.type_id;
                    out_leaf->has_type_id = cur.has_type_id;
                    strncpy(out_leaf->type_name, cur.type_name, sizeof(out_leaf->type_name) - 1);
                    out_leaf->name_id     = cur.name_id;
                    out_leaf->has_name_id = cur.has_name_id;
                    out_leaf->lang_id     = lang_id;
                    out_leaf->data_rva    = data_entry->OffsetToData;
                    out_leaf->data_size   = data_entry->Size;
                    out_leaf->data        = data_ptr;
                    return 1;
                }
            }
        }
    }
    return 0;
}

static int pe_find_cfg_resource(const PEContext *pe, ResourceLeaf *out_leaf) {
    const uint8_t *rsrc_ptr = rva_to_ptr(pe, pe->resource_rva, pe->resource_size);
    if (!rsrc_ptr) return 0;

    ResourceDirContext ctx = { rsrc_ptr, pe->resource_size };
    ResourceTraversal  trav;
    memset(&trav, 0, sizeof(trav));

    return walk_resource_dir(pe, &ctx, 0, 0, trav, out_leaf);
}

static uint32_t *pack_u32_le(const uint8_t *data, size_t size, size_t *out_count) {
    size_t count = (size + 3u) / 4u;
    uint32_t *words = (uint32_t *)calloc(count, sizeof(uint32_t));
    if (!words) return NULL;

    size_t full_words = size / 4u;
    for (size_t i = 0; i < full_words; ++i)
        words[i] = read_u32(data + i * 4u);

    if (size & 3u) {
        size_t tail = full_words * 4u;
        uint32_t val = 0;
        size_t shift = 0;
        for (size_t i = tail; i < size; ++i) {
            val |= (uint32_t)data[i] << shift;
            shift += 8u;
        }
        words[full_words] = val;
    }

    *out_count = count;
    return words;
}

static uint8_t *unpack_u32_le(const uint32_t *words, size_t out_size) {
    uint8_t *out = (uint8_t *)malloc(out_size);
    if (!out) return NULL;
    for (size_t i = 0; i < out_size; ++i)
        out[i] = (uint8_t)((words[i >> 2] >> (8u * (uint32_t)(i & 3u))) & 0xFFu);
    return out;
}

static void xxtea_decrypt_words(uint32_t *words, size_t count, const uint32_t key[4]) {
    if (count <= 1) return;

    const uint32_t delta = 0x9E3779B9u;
    uint32_t rounds = 6u + (uint32_t)(52u / (uint32_t)count);
    uint32_t sum    = rounds * delta;
    uint32_t y      = words[0];

    while (sum != 0) {
        uint32_t e = (sum >> 2) & 3u;
        size_t p = count - 1;
        while (p > 0) {
            uint32_t z  = words[p - 1];
            uint32_t mx = (((y ^ sum) + (z ^ key[e ^ (p & 3u)])) ^
                           (((y >> 3) ^ (z << 4)) + ((z >> 5) ^ (y << 2))));
            words[p] -= mx;
            y = words[p];
            --p;
        }
        uint32_t z  = words[count - 1];
        uint32_t mx = (((y ^ sum) + (z ^ key[e])) ^
                       (((y >> 3) ^ (z << 4)) + ((z >> 5) ^ (y << 2))));
        words[0] -= mx;
        y = words[0];
        sum += 0x61C88647u;
    }
}

static uint8_t *xxtea_unwrap(const uint8_t *blob, size_t blob_size, size_t *out_size) {
    static const uint32_t key[4] = { 0x46463845u, 0u, 0u, 0u };

    if (blob_size == 0) { *out_size = 0; return NULL; }

    size_t word_count = 0;
    uint32_t *words = pack_u32_le(blob, blob_size, &word_count);
    if (!words) die("Out of memory during XXTEA packing");

    xxtea_decrypt_words(words, word_count, key);

    uint32_t size_word = words[word_count - 1];
    size_t max_tail    = word_count * 4u;
    if ((size_t)size_word < max_tail - 7u || (size_t)size_word > max_tail - 4u) {
        free(words);
        die("XXTEA unwrap produced an invalid output length");
    }

    uint8_t *out = unpack_u32_le(words, (size_t)size_word);
    free(words);
    if (!out) die("Out of memory during XXTEA unpack");

    *out_size = (size_t)size_word;
    return out;
}

static int looks_like_metadata(const uint8_t *data, size_t size) {
    if (size < 0x40) return 0;
    if (read_u32(data) != IL2CPP_MAGIC) return 0;

    int in_bounds = 0;
    for (size_t off = 8; off + 8 <= size && off < 0x80; off += 8) {
        uint32_t val_off  = read_u32(data + off);
        uint32_t val_size = read_u32(data + off + 4);
        if (val_off == 0 && val_size == 0) continue;
        if ((size_t)val_off < size && (size_t)val_size <= size &&
            (size_t)val_off + (size_t)val_size <= size)
            ++in_bounds;
    }
    return in_bounds >= 4;
}

static void usage(const char *argv0) {
    fprintf(stderr,
        "Usage: %s <GameAssembly.dll> [--dump-raw <file>] [-o <file>]\n",
        argv0);
    exit(1);
}

int main(int argc, char **argv) {
    if (argc < 2) usage(argv[0]);

    const char *input_path  = argv[1];
    const char *dump_raw    = NULL;
    const char *output_path = "global-metadata-dump.dat";

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--dump-raw") == 0) {
            if (i + 1 >= argc) usage(argv[0]);
            dump_raw = argv[++i];
        } else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
            if (i + 1 >= argc) usage(argv[0]);
            output_path = argv[++i];
        } else {
            usage(argv[0]);
        }
    }

    double t0, t1;

    t0 = now_seconds();
    size_t file_size;
    uint8_t *file_data = read_entire_file(input_path, &file_size);
    PEContext pe;
    pe_init(&pe, file_data, file_size);
    t1 = now_seconds();
    printf("load PE: %.3fs\n", t1 - t0);

    t0 = now_seconds();
    ResourceLeaf leaf;
    if (!pe_find_cfg_resource(&pe, &leaf)) {
        free(file_data);
        die("Failed to locate CFG/130 in the PE resource directory");
    }
    t1 = now_seconds();
    printf("locate CFG/130: %.3fs\n", t1 - t0);
    printf("container name_id=%u lang_id=%u rva=0x%X size=0x%X (%u)\n",
        leaf.name_id, leaf.lang_id, leaf.data_rva, leaf.data_size, leaf.data_size);

    if (dump_raw) {
        write_file(dump_raw, leaf.data, leaf.data_size);
        printf("wrote raw CFG container: %s\n", dump_raw);
    }

    t0 = now_seconds();
    size_t xxtea_size;
    uint8_t *xxtea_data = xxtea_unwrap(leaf.data, leaf.data_size, &xxtea_size);
    t1 = now_seconds();
    printf("XXTEA unwrap: %.3fs\n", t1 - t0);
    printf("output size: 0x%zX (%zu)\n", xxtea_size, xxtea_size);
    printf("metadata header valid: %s\n", looks_like_metadata(xxtea_data, xxtea_size) ? "yes" : "no");

    write_file(output_path, xxtea_data, xxtea_size);
    printf("wrote: %s\n", output_path);

    free(xxtea_data);
    free(file_data);
    return 0;
}