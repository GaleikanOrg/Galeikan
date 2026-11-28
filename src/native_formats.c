#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef GALEIKAN_FORMATS_IMPORT_FINGERPRINT
#include "native_asm_bridge.h"
#endif

/* Native Source: boxed backing, parent, start, end, and provenance fields. */
typedef struct {
    const uint8_t *backing;
    const void *parent;
    uint64_t start;
    uint64_t end;
} GakSourceHead;

typedef struct {
    const void *source;
    uint64_t kind; /* 1 = PE, 2 = ELF */
    uint64_t bits;
    uint64_t big_endian;
    uint64_t machine;
    uint64_t sections;
    uint64_t dll_characteristics;
    uint64_t dll_available;
    uint64_t section_wx;
    uint64_t file_type;
    uint64_t stack_flags;
    uint64_t stack_available;
    uint64_t program_headers_present;
    uint64_t relro_segment;
    uint64_t load_count;
    uint64_t load_rwx;
    uint64_t bind_now; /* 0 = unknown, 1 = absent, 2 = present */
    uint64_t bind_now_field_available;
    uint64_t bind_now_field_at;
    uint64_t bind_now_field_value;
    uint64_t machine_at;
    uint64_t entry_at;
    uint64_t entry_width;
    uint64_t entry;
    uint64_t sections_at;
    uint64_t sections_width;
    uint64_t dll_at;
    uint64_t image_base_at;
    uint64_t image_base_width;
    uint64_t stack_flags_at;
    uint64_t section_table;
    uint64_t section_stride;
    uint64_t name_table_offset;
    uint64_t name_table_size;
    uint64_t name_table_available;
    uint64_t headers_size;
    uint64_t headers_available;
    uint64_t declared_file_end;
    uint64_t program_table;
    uint64_t program_stride;
    uint64_t program_count;
} GakFormat;

typedef struct {
    const GakSourceHead *source;
    uint64_t start;
    uint64_t end;
    uint64_t address_kind; /* 0 = ordinary view, 1 = PE RVA, 2 = ELF VA, 3 = PE VA */
    uint64_t address;
} GakFormatRange;

static GakFormatRange *gak_format_range(const GakFormat *format,
                                        uint64_t start, uint64_t end,
                                        uint64_t address_kind, uint64_t address);

typedef struct {
    const void *source;
    uint64_t offset;
    uint64_t width;
    uint64_t value;
    const void *decoder;
} GakNumericField;

typedef struct {
    const GakSourceHead *source;
    const GakFormat *format;
    uint64_t file_offset;
    uint64_t file_size;
    uint64_t virtual_address;
    uint64_t virtual_size;
    uint64_t flags;
    uint64_t writable;
    uint64_t executable;
    uint64_t file_backed;
    uint64_t index;
} GakSection;

typedef struct {
    uint64_t length;
    char text[128];
} GakText;

static const GakText text_pe = {2, "pe"};
static const GakText text_elf = {3, "elf"};
static const GakText text_little = {6, "little"};
static const GakText text_big = {3, "big"};
static const GakText text_unknown = {7, "unknown"};
static const GakText text_x86 = {3, "x86"};
static const GakText text_x86_64 = {6, "x86_64"};
static const GakText text_arm = {3, "arm"};
static const GakText text_aarch64 = {7, "aarch64"};
static const GakText text_riscv = {5, "riscv"};
static const GakText text_present = {7, "present"};
static const GakText text_absent = {6, "absent"};
static const GakText text_not_applicable = {14, "not_applicable"};
static const GakText text_u16le = {5, "u16le"};
static const GakText text_u16be = {5, "u16be"};
static const GakText text_u32le = {5, "u32le"};
static const GakText text_u32be = {5, "u32be"};
static const GakText text_u64le = {5, "u64le"};
static const GakText text_u64be = {5, "u64be"};
static const GakText text_name = {4, "name"};
static const GakText text_ordinal = {7, "ordinal"};
static const GakText text_rva = {3, "rva"};
static const GakText text_va = {2, "va"};
static const GakText text_section_offset = {14, "section_offset"};
static const GakText text_forwarder = {9, "forwarder"};
static GakText error_text;
uint8_t *gak_formats_error;
static size_t format_memory;

static void gak_format_fail(const char *message) {
    size_t length = strlen(message);
    if (length > sizeof(error_text.text)) length = sizeof(error_text.text);
    error_text.length = (uint64_t)length;
    memcpy(error_text.text, message, length);
    gak_formats_error = (uint8_t *)&error_text;
}

static int gak_span(uint64_t length, uint64_t offset, uint64_t width) {
    return offset <= length && width <= length - offset;
}

static uint64_t gak_number(const uint8_t *bytes, uint64_t offset,
                           unsigned width, int big) {
    uint64_t value = 0;
    for (unsigned index = 0; index < width; index++) {
        unsigned shift = big ? 8u * (width - index - 1u) : 8u * index;
        value |= (uint64_t)bytes[offset + index] << shift;
    }
    return value;
}

static int gak_pe(const uint8_t *bytes, uint64_t length, GakFormat *report) {
    if (!gak_span(length, 0, 64)) return 0;
    uint64_t offset = gak_number(bytes, 0x3c, 4, 0);
    if (offset < 64) { gak_format_fail("invalid PE offset"); return 0; }
    if (!gak_span(length, offset, 24)) return 0;
    if (memcmp(bytes + offset, "PE\0\0", 4) != 0) {
        gak_format_fail("missing PE signature");
        return 0;
    }
    uint64_t coff = offset + 4;
    uint64_t optional = coff + 20;
    uint64_t optional_size = gak_number(bytes, coff + 16, 2, 0);
    if (!gak_span(length, optional, optional_size)) return 0;
    if (optional_size < 20) { gak_format_fail("PE optional header too short"); return 0; }
    uint64_t magic = gak_number(bytes, optional, 2, 0);
    if (magic != 0x10b && magic != 0x20b) {
        gak_format_fail("invalid PE magic");
        return 0;
    }
    uint64_t sections = gak_number(bytes, coff + 2, 2, 0);
    if (!gak_span(length, optional + optional_size, sections * 40)) return 0;
    report->kind = 1;
    report->bits = magic == 0x10b ? 32 : 64;
    report->big_endian = 0;
    report->machine = gak_number(bytes, coff, 2, 0);
    report->machine_at = coff;
    report->sections = sections;
    report->section_table = optional + optional_size;
    report->section_stride = 40;
    report->sections_at = coff + 2;
    report->sections_width = 2;
    report->entry_at = optional + 16;
    report->entry_width = 4;
    report->entry = gak_number(bytes, report->entry_at, 4, 0);
    report->declared_file_end = report->section_table + sections * 40u;
    if (optional_size >= 64) {
        report->headers_available = 1;
        report->headers_size = gak_number(bytes, optional + 60, 4, 0);
        if (report->headers_size > report->declared_file_end)
            report->declared_file_end = report->headers_size;
    }
    if (optional_size >= 72) {
        report->dll_available = 1;
        report->dll_at = optional + 70;
        report->dll_characteristics = gak_number(bytes, optional + 70, 2, 0);
    }
    uint64_t image_base_offset = magic == 0x10b ? 28 : 24;
    uint64_t image_base_width = magic == 0x10b ? 4 : 8;
    if (optional_size >= image_base_offset + image_base_width) {
        report->image_base_at = optional + image_base_offset;
        report->image_base_width = image_base_width;
    }
    for (uint64_t index = 0; index < sections; index++) {
        uint64_t at = optional + optional_size + index * 40;
        uint64_t raw_size = gak_number(bytes, at + 16, 4, 0);
        uint64_t raw_offset = gak_number(bytes, at + 20, 4, 0);
        if (raw_size > 0 && raw_offset + raw_size > report->declared_file_end)
            report->declared_file_end = raw_offset + raw_size;
        uint64_t flags = gak_number(bytes, at + 36, 4, 0);
        if ((flags & 0xa0000000u) == 0xa0000000u) report->section_wx = 1;
    }
    return 1;
}

static int gak_elf(const uint8_t *bytes, uint64_t length, GakFormat *report) {
    if (!gak_span(length, 0, 16)) return 0;
    unsigned width;
    uint64_t header_size, shoff_at, shentsize_at, shnum_at, phoff_at, phentsize_at, phnum_at;
    if (bytes[4] == 1) {
        width = 4; header_size = 52; shoff_at = 32; shentsize_at = 46; shnum_at = 48;
        phoff_at = 28; phentsize_at = 42; phnum_at = 44;
    } else if (bytes[4] == 2) {
        width = 8; header_size = 64; shoff_at = 40; shentsize_at = 58; shnum_at = 60;
        phoff_at = 32; phentsize_at = 54; phnum_at = 56;
    } else { gak_format_fail("invalid ELF class"); return 0; }
    if (bytes[5] != 1 && bytes[5] != 2) {
        gak_format_fail("invalid ELF byte order"); return 0;
    }
    int big = bytes[5] == 2;
    if (bytes[6] != 1 || !gak_span(length, 0, header_size) ||
        gak_number(bytes, 20, 4, big) != 1 ||
        gak_number(bytes, width == 4 ? 40 : 52, 2, big) != header_size) {
        gak_format_fail("invalid ELF header"); return 0;
    }
    uint64_t shoff = gak_number(bytes, shoff_at, width, big);
    uint64_t shentsize = gak_number(bytes, shentsize_at, 2, big);
    uint64_t shnum = gak_number(bytes, shnum_at, 2, big);
    uint64_t shstrndx = gak_number(bytes, width == 4 ? 50 : 62, 2, big);
    report->sections_at = shnum_at;
    report->sections_width = 2;
    report->declared_file_end = header_size;
    if (shoff == 0) {
        if (shnum != 0 || shstrndx != 0) {
            gak_format_fail("ELF sections without a section table"); return 0;
        }
    } else {
        if (shentsize != (width == 4 ? 40u : 64u) ||
            !gak_span(length, shoff, shentsize)) {
            gak_format_fail("invalid ELF section table"); return 0;
        }
        if (shnum == 0) {
            report->sections_at = shoff + (width == 4 ? 20 : 32);
            report->sections_width = width;
            shnum = gak_number(bytes, report->sections_at, width, big);
        }
        if (shnum > 100000 || shnum > UINT64_MAX / shentsize ||
            !gak_span(length, shoff, shnum * shentsize)) {
            gak_format_fail("invalid ELF section count"); return 0;
        }
        if (shnum > 0) {
            uint64_t name_index = shstrndx == 0xffff
                ? gak_number(bytes, shoff + (width == 4 ? 24 : 40), 4, big)
                : shstrndx;
            if (name_index >= shnum) {
                gak_format_fail("ELF section name table index out of range"); return 0;
            }
            if (name_index != 0) {
                uint64_t name_at = shoff + name_index * shentsize;
                uint64_t file_offset = gak_number(bytes, name_at + (width == 4 ? 16 : 24), width, big);
                uint64_t file_size = gak_number(bytes, name_at + (width == 4 ? 20 : 32), width, big);
                if (gak_span(length, file_offset, file_size)) {
                    report->name_table_available = 1;
                    report->name_table_offset = file_offset;
                    report->name_table_size = file_size;
                }
            }
        } else if (shstrndx != 0) {
            gak_format_fail("ELF section names without a section table"); return 0;
        }
        for (uint64_t index = 0; index < shnum; index++) {
            uint64_t at = shoff + index * shentsize;
            uint64_t kind = gak_number(bytes, at + 4, 4, big);
            uint64_t file_offset = gak_number(bytes, at + (width == 4 ? 16 : 24), width, big);
            uint64_t file_size = gak_number(bytes, at + (width == 4 ? 20 : 32), width, big);
            if (index != 0 && kind != 8 && file_size > 0 &&
                file_offset > UINT64_MAX - file_size) {
                gak_format_fail("ELF section range overflow"); return 0;
            }
            if (index != 0 && kind != 8 && file_size > 0 &&
                file_offset + file_size > report->declared_file_end)
                report->declared_file_end = file_offset + file_size;
        }
        if (shoff + shnum * shentsize > report->declared_file_end)
            report->declared_file_end = shoff + shnum * shentsize;
    }
    uint64_t phoff = gak_number(bytes, phoff_at, width, big);
    uint64_t phentsize = gak_number(bytes, phentsize_at, 2, big);
    uint64_t phnum = gak_number(bytes, phnum_at, 2, big);
    if (phnum == 0xffff) {
        if (shoff == 0 || shentsize == 0) {
            gak_format_fail("extended ELF program count needs section header zero"); return 0;
        }
        phnum = gak_number(bytes, shoff + (width == 4 ? 28 : 44), 4, big);
    }
    if (phnum > 10000) { gak_format_fail("ELF program count exceeds limit"); return 0; }
    if (phnum > 0 && (phoff == 0 || phentsize != (width == 4 ? 32u : 56u) ||
                      phnum > UINT64_MAX / phentsize ||
                      !gak_span(length, phoff, phnum * phentsize))) {
        gak_format_fail("invalid ELF program header table"); return 0;
    }
    report->program_table = phoff;
    report->program_stride = phentsize;
    report->program_count = phnum;
    if (phnum > 0 && phoff + phnum * phentsize > report->declared_file_end)
        report->declared_file_end = phoff + phnum * phentsize;
    int dynamic_seen = 0;
    uint64_t dynamic_offset = 0, dynamic_size = 0;
    for (uint64_t index = 0; index < phnum; index++) {
        uint64_t at = phoff + index * phentsize;
        uint64_t kind = gak_number(bytes, at, 4, big);
        uint64_t file_offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        uint64_t file_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        if (kind != 0 && file_size > 0 && file_offset > UINT64_MAX - file_size) {
            gak_format_fail("ELF segment file range overflow"); return 0;
        }
        if (kind != 0 && file_size > 0 &&
            file_offset + file_size > report->declared_file_end)
            report->declared_file_end = file_offset + file_size;
        if (kind == 0x6474e551u) {
            report->stack_available = 1;
            report->stack_flags_at = at + (width == 4 ? 24 : 4);
            report->stack_flags = gak_number(bytes, at + (width == 4 ? 24 : 4), 4, big);
        }
        if (kind == 0x6474e552u) {
            uint64_t size = gak_number(bytes, at + (width == 4 ? 20 : 40), width, big);
            if (size > 0) report->relro_segment = 1;
        }
        if (kind == 2 && dynamic_seen++) {
            gak_format_fail("multiple ELF PT_DYNAMIC segments"); return 0;
        }
        if (kind == 2) { dynamic_offset = file_offset; dynamic_size = file_size; }
        if (kind != 1) continue;
        uint64_t memory_size = gak_number(bytes, at + (width == 4 ? 20 : 40), width, big);
        if (file_size > memory_size) {
            gak_format_fail("ELF load segment file size exceeds memory size"); return 0;
        }
        uint64_t virtual_address = gak_number(bytes, at + (width == 4 ? 8 : 16), width, big);
        if (virtual_address > UINT64_MAX - memory_size) {
            gak_format_fail("ELF segment VA overflow"); return 0;
        }
        if (width == 4 && virtual_address + memory_size > (uint64_t)UINT32_MAX + 1u) {
            gak_format_fail("ELF load segment outside ELF32 address space"); return 0;
        }
        report->load_count++;
        uint64_t flags = gak_number(bytes, at + (width == 4 ? 24 : 4), 4, big);
        if ((flags & 7u) == 7u) report->load_rwx = 1;
    }
    if (dynamic_seen && dynamic_size > 0 && dynamic_size <= 1024u * 1024u &&
        dynamic_size % (width * 2u) == 0 && gak_span(length, dynamic_offset, dynamic_size)) {
        int marker = 0, flags_seen = 0, flags1_seen = 0, duplicate = 0, terminated = 0;
        uint64_t flags = 0, flags1 = 0, marker_at = 0, flags_at = 0, flags1_at = 0;
        for (uint64_t index = 0; index < dynamic_size / (width * 2u); index++) {
            uint64_t at = dynamic_offset + index * (width * 2u);
            uint64_t tag = gak_number(bytes, at, width, big);
            if (tag == 0) { terminated = 1; break; }
            if (tag != 24 && tag != 30 && tag != 0x6ffffffbu) continue;
            uint64_t value = gak_number(bytes, at + width, width, big);
            if (tag == 24) { if (marker) duplicate = 1; marker = 1; marker_at = at; }
            if (tag == 30) { if (flags_seen) duplicate = 1; flags_seen = 1; flags = value; flags_at = at + width; }
            if (tag == 0x6ffffffbu) { if (flags1_seen) duplicate = 1; flags1_seen = 1; flags1 = value; flags1_at = at + width; }
        }
        if (terminated && !duplicate) {
            report->bind_now = marker || (flags_seen && (flags & 8u)) ||
                               (flags1_seen && (flags1 & 1u)) ? 2 : 1;
            if (marker) {
                report->bind_now_field_available = 1;
                report->bind_now_field_at = marker_at;
                report->bind_now_field_value = 24;
            } else if (flags_seen && (flags & 8u)) {
                report->bind_now_field_available = 1;
                report->bind_now_field_at = flags_at;
                report->bind_now_field_value = flags;
            } else if (flags1_seen) {
                report->bind_now_field_available = 1;
                report->bind_now_field_at = flags1_at;
                report->bind_now_field_value = flags1;
            } else if (flags_seen) {
                report->bind_now_field_available = 1;
                report->bind_now_field_at = flags_at;
                report->bind_now_field_value = flags;
            }
        }
    }
    report->kind = 2;
    report->bits = width * 8u;
    report->big_endian = (uint64_t)big;
    report->machine = gak_number(bytes, 18, 2, big);
    report->machine_at = 18;
    report->entry_at = 24;
    report->entry_width = width;
    report->entry = gak_number(bytes, 24, width, big);
    report->sections = shnum;
    report->section_table = shoff;
    report->section_stride = shentsize;
    report->file_type = gak_number(bytes, 16, 2, big);
    report->program_headers_present = phnum != 0;
    return 1;
}

void *gak_native_formats_probe(const void *source_pointer) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return NULL; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return NULL;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, sizeof(backing_size));
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return NULL; }
    if (format_memory > 64u * 1024u * 1024u - sizeof(GakFormat)) {
        gak_format_fail("format memory limit"); return NULL;
    }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    GakFormat report = {0};
    report.source = source_pointer;
    int valid;
    if (length >= 2 && memcmp(bytes, "MZ", 2) == 0) {
        valid = gak_pe(bytes, length, &report);
    } else if (length >= 4 && memcmp(bytes, "\x7f" "ELF", 4) == 0) {
        valid = gak_elf(bytes, length, &report);
    } else {
        gak_format_fail("unknown binary format"); return NULL;
    }
    if (!valid) {
        if (!gak_formats_error) gak_format_fail("truncated binary header");
        return NULL;
    }
    GakFormat *result = malloc(sizeof(*result));
    if (!result) { gak_format_fail("native allocation failed"); return NULL; }
    *result = report;
    format_memory += sizeof(*result);
    return result;
}

uint64_t gak_native_formats_bits(const void *value) { return ((const GakFormat *)value)->bits; }
uint64_t gak_native_formats_count(const void *value) { return ((const GakFormat *)value)->sections; }
int64_t gak_native_formats_load_count(const void *value) {
    gak_formats_error = NULL;
    const GakFormat *format = value;
    if (!format || format->kind != 2) {
        gak_format_fail("ELF load segments require an ELF image");
        return -1;
    }
    return (int64_t)format->load_count;
}
static int gak_elf_load_header(const GakFormat *format, int64_t index,
                               const uint8_t **bytes_out, uint64_t *at_out) {
    gak_formats_error = NULL;
    if (!format || format->kind != 2) {
        gak_format_fail("ELF load segments require an ELF image");
        return 0;
    }
    if (index < 0 || (uint64_t)index >= format->load_count) {
        gak_format_fail("ELF load segment index out of range");
        return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t ordinal = 0;
    for (uint64_t at_index = 0; at_index < format->program_count; at_index++) {
        uint64_t at = format->program_table + at_index * format->program_stride;
        if (gak_number(bytes, at, 4, format->big_endian) != 1) continue;
        if (ordinal++ != (uint64_t)index) continue;
        *bytes_out = bytes;
        *at_out = at;
        return 1;
    }
    gak_format_fail("ELF load segment index out of range");
    return 0;
}
uint64_t gak_native_formats_load_field_u64(const void *value, int64_t index, uint64_t field) {
    const GakFormat *format = value;
    const uint8_t *bytes;
    uint64_t at;
    if (!gak_elf_load_header(format, index, &bytes, &at)) return 0;
    unsigned width = format->bits == 32 ? 4 : 8;
    switch (field) {
        case 0: return gak_number(bytes, at + (width == 4 ? 4 : 8), width, format->big_endian);
        case 1: return gak_number(bytes, at + (width == 4 ? 16 : 32), width, format->big_endian);
        case 2: return gak_number(bytes, at + (width == 4 ? 8 : 16), width, format->big_endian);
        case 3: return gak_number(bytes, at + (width == 4 ? 20 : 40), width, format->big_endian);
        case 4: return gak_number(bytes, at + (width == 4 ? 24 : 4), 4, format->big_endian);
        default: gak_format_fail("unknown ELF load segment field"); return 0;
    }
}
int64_t gak_native_formats_load_index_at_address(const void *value, uint64_t address) {
    gak_formats_error = NULL;
    const GakFormat *format = value;
    if (!format || format->kind != 2) {
        gak_format_fail("ELF load segments require an ELF image");
        return -1;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int64_t ordinal = 0;
    for (uint64_t at_index = 0; at_index < format->program_count; at_index++) {
        uint64_t at = format->program_table + at_index * format->program_stride;
        if (gak_number(bytes, at, 4, format->big_endian) != 1) continue;
        uint64_t start = gak_number(bytes, at + (width == 4 ? 8 : 16), width, format->big_endian);
        uint64_t size = gak_number(bytes, at + (width == 4 ? 20 : 40), width, format->big_endian);
        if (address >= start && address - start < size) return ordinal;
        ordinal++;
    }
    gak_format_fail("no ELF load segment covers address");
    return -1;
}
const void *gak_native_formats_kind(const void *value) {
    return ((const GakFormat *)value)->kind == 1 ? &text_pe : &text_elf;
}
const void *gak_native_formats_endian(const void *value) {
    return ((const GakFormat *)value)->big_endian ? &text_big : &text_little;
}
const void *gak_native_formats_arch(const void *value) {
    const GakFormat *format = value;
    uint64_t machine = format->machine;
    if ((format->kind == 1 && machine == 0x014c) || (format->kind == 2 && machine == 3)) return &text_x86;
    if ((format->kind == 1 && machine == 0x8664) || (format->kind == 2 && machine == 62)) return &text_x86_64;
    if ((format->kind == 1 && (machine == 0x01c0 || machine == 0x01c2 || machine == 0x01c4)) ||
        (format->kind == 2 && machine == 40)) return &text_arm;
    if ((format->kind == 1 && (machine == 0xaa64 || machine == 0xa641 || machine == 0xa64e)) ||
        (format->kind == 2 && machine == 183)) return &text_aarch64;
    if ((format->kind == 1 && (machine == 0x5032 || machine == 0x5064 || machine == 0x5128)) ||
        (format->kind == 2 && machine == 243)) return &text_riscv;
    return &text_unknown;
}

static int gak_format_name(const void *boxed, const char *literal) {
    if (!boxed) return 0;
    uint64_t length;
    memcpy(&length, boxed, sizeof(length));
    size_t expected = strlen(literal);
    return length == expected && memcmp((const uint8_t *)boxed + 8, literal, expected) == 0;
}

/* Keep optional-header field bounds aligned with the Rust PE parser. */
static int gak_pe_header_field(const GakFormat *format, const void *name,
                               uint64_t *offset, uint64_t *width) {
    if (format->kind != 1) return 0;
    static const struct {
        const char *name;
        uint64_t relative;
        uint64_t width;
        int optional;
    } fields[] = {
        {"time_date_stamp", 4, 4, 0},
        {"pointer_to_symbol_table", 8, 4, 0},
        {"number_of_symbols", 12, 4, 0},
        {"file_characteristics", 18, 2, 0},
        {"section_alignment", 32, 4, 1},
        {"file_alignment", 36, 4, 1},
        {"size_of_image", 56, 4, 1},
        {"size_of_headers", 60, 4, 1},
        {"checksum", 64, 4, 1},
        {"subsystem", 68, 2, 1},
    };
    uint64_t optional = format->entry_at - 16;
    uint64_t optional_size = format->section_table - optional;
    for (size_t index = 0; index < sizeof fields / sizeof fields[0]; index++) {
        if (!gak_format_name(name, fields[index].name)) continue;
        if (fields[index].optional &&
            optional_size < fields[index].relative + fields[index].width) return 0;
        *offset = (fields[index].optional ? optional : format->machine_at) + fields[index].relative;
        *width = fields[index].width;
        return 1;
    }
    return 0;
}

void *gak_native_formats_field(const void *value, const void *name) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || !name) { gak_format_fail("invalid format field"); return NULL; }
    uint64_t offset = 0, width = 0, number = 0;
    if (gak_format_name(name, "machine")) {
        offset = format->machine_at; width = 2; number = format->machine;
    } else if (gak_format_name(name, "entry")) {
        offset = format->entry_at; width = format->entry_width; number = format->entry;
    } else if (gak_format_name(name, "sections")) {
        offset = format->sections_at; width = format->sections_width; number = format->sections;
    } else if (gak_format_name(name, "dll_characteristics") && format->dll_available) {
        offset = format->dll_at; width = 2; number = format->dll_characteristics;
    } else if (gak_format_name(name, "image_base") && format->image_base_width) {
        offset = format->image_base_at; width = format->image_base_width;
        const GakSourceHead *source = format->source;
        const uint8_t *bytes = source->backing + 8 + source->start;
        number = gak_number(bytes, offset, (unsigned)width, 0);
    } else if (gak_format_name(name, "file_type") && format->kind == 2) {
        offset = 16; width = 2; number = format->file_type;
    } else if (gak_format_name(name, "gnu_stack_flags") && format->stack_available) {
        offset = format->stack_flags_at; width = 4; number = format->stack_flags;
    } else if (gak_pe_header_field(format, name, &offset, &width)) {
        const GakSourceHead *source = format->source;
        const uint8_t *bytes = source->backing + 8 + source->start;
        number = gak_number(bytes, offset, (unsigned)width, 0);
    } else {
        gak_format_fail("unknown format field"); return NULL;
    }
    const void *decoder;
    if (width == 2) decoder = format->big_endian ? (const void *)&text_u16be : (const void *)&text_u16le;
    else if (width == 4) decoder = format->big_endian ? (const void *)&text_u32be : (const void *)&text_u32le;
    else decoder = format->big_endian ? (const void *)&text_u64be : (const void *)&text_u64le;
    if (format_memory > 64u * 1024u * 1024u - sizeof(GakNumericField)) {
        gak_format_fail("format memory limit"); return NULL;
    }
    GakNumericField *result = malloc(sizeof(*result));
    if (!result) { gak_format_fail("native allocation failed"); return NULL; }
    *result = (GakNumericField){format->source, offset, width, number, decoder};
    format_memory += sizeof(*result);
    return result;
}

void *gak_native_formats_section(const void *value, int64_t index) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || index < 0 || (uint64_t)index >= format->sections) {
        gak_format_fail("section index out of range"); return NULL;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t at = format->section_table + (uint64_t)index * format->section_stride;
    GakSection section = {0};
    section.source = source;
    section.format = format;
    section.index = (uint64_t)index;
    if (format->kind == 1) {
        section.virtual_size = gak_number(bytes, at + 8, 4, 0);
        section.virtual_address = gak_number(bytes, at + 12, 4, 0);
        section.file_size = gak_number(bytes, at + 16, 4, 0);
        section.file_offset = gak_number(bytes, at + 20, 4, 0);
        section.flags = gak_number(bytes, at + 36, 4, 0);
        section.writable = (section.flags & 0x80000000u) != 0;
        section.executable = (section.flags & 0x20000000u) != 0;
        section.file_backed = section.file_size != 0;
    } else {
        unsigned width = format->bits == 32 ? 4 : 8;
        int big = format->big_endian != 0;
        uint64_t kind = gak_number(bytes, at + 4, 4, big);
        section.flags = gak_number(bytes, at + 8, width, big);
        section.virtual_address = gak_number(bytes, at + (width == 4 ? 12 : 16), width, big);
        section.file_offset = gak_number(bytes, at + (width == 4 ? 16 : 24), width, big);
        section.virtual_size = gak_number(bytes, at + (width == 4 ? 20 : 32), width, big);
        section.file_size = index == 0 || kind == 8 ? 0 : section.virtual_size;
        section.writable = (section.flags & 1u) != 0;
        section.executable = (section.flags & 4u) != 0;
        section.file_backed = index != 0 && kind != 8 && section.file_size != 0;
    }
    if (format_memory > 64u * 1024u * 1024u - sizeof(GakSection)) {
        gak_format_fail("format memory limit"); return NULL;
    }
    GakSection *result = malloc(sizeof(*result));
    if (!result) { gak_format_fail("native allocation failed"); return NULL; }
    *result = section;
    format_memory += sizeof(*result);
    return result;
}

static void *gak_native_formats_section_at(const void *value, uint64_t point,
                                            int by_address) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format) { gak_format_fail("invalid Format"); return NULL; }
    if (by_address && format->kind == 2 && format->file_type == 1) {
        gak_format_fail("section address lookup is unavailable for relocatable ELF");
        return NULL;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    for (uint64_t index = 0; index < format->sections; index++) {
        uint64_t at = format->section_table + index * format->section_stride;
        uint64_t file_offset, file_size, address, virtual_size;
        if (format->kind == 1) {
            virtual_size = gak_number(bytes, at + 8, 4, 0);
            address = gak_number(bytes, at + 12, 4, 0);
            file_size = gak_number(bytes, at + 16, 4, 0);
            file_offset = gak_number(bytes, at + 20, 4, 0);
            if (virtual_size < file_size) virtual_size = file_size;
        } else {
            uint64_t kind = gak_number(bytes, at + 4, 4, big);
            uint64_t flags = gak_number(bytes, at + 8, width, big);
            if (by_address && (flags & 2u) == 0) continue;
            address = gak_number(bytes, at + (width == 4 ? 12 : 16), width, big);
            file_offset = gak_number(bytes, at + (width == 4 ? 16 : 24), width, big);
            virtual_size = gak_number(bytes, at + (width == 4 ? 20 : 32), width, big);
            file_size = index == 0 || kind == 8 ? 0 : virtual_size;
        }
        uint64_t start = by_address ? address : file_offset;
        uint64_t size = by_address ? virtual_size : file_size;
        if (size && point >= start && point - start < size)
            return gak_native_formats_section(value, (int64_t)index);
    }
    gak_format_fail(by_address ? "address is not within a section"
                               : "file offset is not within a file-backed section");
    return NULL;
}

void *gak_native_formats_section_at_offset(const void *value, int64_t offset) {
    if (offset < 0) {
        gak_formats_error = NULL;
        gak_format_fail("section file offset out of range");
        return NULL;
    }
    return gak_native_formats_section_at(value, (uint64_t)offset, 0);
}

void *gak_native_formats_section_at_address(const void *value, uint64_t address) {
    return gak_native_formats_section_at(value, address, 1);
}

static void *gak_format_box(const char *text, size_t length) {
    if (length > 64u * 1024u * 1024u - 8u ||
        format_memory > 64u * 1024u * 1024u - 8u - length) {
        gak_format_fail("format memory limit"); return NULL;
    }
    uint8_t *box = malloc(length + 8);
    if (!box) { gak_format_fail("native allocation failed"); return NULL; }
    uint64_t wide = (uint64_t)length;
    memcpy(box, &wide, 8);
    if (length) memcpy(box + 8, text, length);
    format_memory += length + 8;
    return box;
}

typedef struct {
    uint64_t bytes;
    uint64_t entries;
    uint8_t id[64];
    size_t id_size;
} GakBuildIdScan;

static int gak_scan_build_id_notes(const uint8_t *bytes, uint64_t length,
                                   uint64_t offset, uint64_t size, int big,
                                   GakBuildIdScan *scan) {
    if (!size) return 1;
    if (size > 16u * 1024u * 1024u - scan->bytes) {
        gak_format_fail("ELF note data exceeds 16 MiB"); return 0;
    }
    scan->bytes += size;
    if (!gak_span(length, offset, size)) {
        gak_format_fail("ELF note range outside captured Source"); return 0;
    }
    const uint8_t *notes = bytes + offset;
    uint64_t cursor = 0;
    while (cursor < size) {
        if (size - cursor < 12) {
            gak_format_fail("truncated ELF note header"); return 0;
        }
        if (++scan->entries > 100000u) {
            gak_format_fail("ELF note entry limit exceeded"); return 0;
        }
        uint64_t name_size = gak_number(notes, cursor, 4, big);
        uint64_t data_size = gak_number(notes, cursor + 4, 4, big);
        uint64_t kind = gak_number(notes, cursor + 8, 4, big);
        cursor += 12;
        uint64_t padded_name = (name_size + 3u) & ~(uint64_t)3u;
        if (padded_name > size - cursor) {
            gak_format_fail("truncated ELF note name"); return 0;
        }
        const uint8_t *name = notes + cursor;
        cursor += padded_name;
        uint64_t padded_data = (data_size + 3u) & ~(uint64_t)3u;
        if (padded_data > size - cursor) {
            gak_format_fail("truncated ELF note data"); return 0;
        }
        const uint8_t *data = notes + cursor;
        cursor += padded_data;
        if (kind == 3 && name_size == 4 && memcmp(name, "GNU\0", 4) == 0) {
            if (!data_size) {
                gak_format_fail("ELF build ID is empty"); return 0;
            }
            if (data_size > sizeof(scan->id)) {
                gak_format_fail("ELF build ID exceeds 64 bytes"); return 0;
            }
            if (scan->id_size &&
                (scan->id_size != (size_t)data_size ||
                 memcmp(scan->id, data, (size_t)data_size) != 0)) {
                gak_format_fail("conflicting ELF build IDs"); return 0;
            }
            memcpy(scan->id, data, (size_t)data_size);
            scan->id_size = (size_t)data_size;
        }
    }
    return 1;
}

void *gak_native_formats_build_id(const void *value) {
    gak_formats_error = NULL;
    const GakFormat *format = value;
    if (!format) { gak_format_fail("invalid Format"); return NULL; }
    if (format->kind != 2) {
        gak_format_fail("ELF build ID requires an ELF image"); return NULL;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    GakBuildIdScan scan = {0};
    for (uint64_t index = 0; index < format->program_count; index++) {
        uint64_t at = format->program_table + index * format->program_stride;
        if (gak_number(bytes, at, 4, big) != 4) continue;
        uint64_t offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        uint64_t size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        if (!gak_scan_build_id_notes(bytes, length, offset, size, big, &scan)) return NULL;
    }
    for (uint64_t index = 1; index < format->sections; index++) {
        uint64_t at = format->section_table + index * format->section_stride;
        if (gak_number(bytes, at + 4, 4, big) != 7) continue;
        uint64_t offset = gak_number(bytes, at + (width == 4 ? 16 : 24), width, big);
        uint64_t size = gak_number(bytes, at + (width == 4 ? 20 : 32), width, big);
        if (!gak_scan_build_id_notes(bytes, length, offset, size, big, &scan)) return NULL;
    }
    static const char digits[] = "0123456789abcdef";
    char hex[128];
    for (size_t index = 0; index < scan.id_size; index++) {
        hex[2 * index] = digits[scan.id[index] >> 4];
        hex[2 * index + 1] = digits[scan.id[index] & 15];
    }
    return gak_format_box(hex, 2 * scan.id_size);
}

typedef struct {
    uint64_t count;
    const uint8_t *name;
    uint64_t name_size;
    uint64_t kind;
    uint64_t offset;
    uint64_t size;
    uint64_t core_count;
    uint64_t core_offset;
    uint64_t core_size;
    uint64_t auxv_count;
    uint64_t auxv_offset;
    uint64_t auxv_size;
    uint64_t prstatus_count;
    uint64_t prstatus_index;
    uint64_t prstatus_offset;
    uint64_t prstatus_size;
    int check_prstatus;
    int select_prstatus;
} GakElfNoteSelection;

static int gak_elf_note_region(const uint8_t *bytes, uint64_t length,
                               uint64_t offset, uint64_t size, int big,
                               int64_t selected, GakElfNoteSelection *result,
                               uint64_t *total_bytes) {
    if (!size) return 1;
    if (size > 16u * 1024u * 1024u - *total_bytes) {
        gak_format_fail("ELF note data exceeds 16 MiB"); return 0;
    }
    *total_bytes += size;
    if (!gak_span(length, offset, size)) {
        gak_format_fail("ELF note range outside captured Source"); return 0;
    }
    uint64_t cursor = 0;
    while (cursor < size) {
        if (size - cursor < 12) {
            gak_format_fail("truncated ELF note header"); return 0;
        }
        if (result->count >= 100000u) {
            gak_format_fail("ELF note entry limit exceeded"); return 0;
        }
        uint64_t name_size = gak_number(bytes, offset + cursor, 4, big);
        uint64_t data_size = gak_number(bytes, offset + cursor + 4, 4, big);
        uint64_t kind = gak_number(bytes, offset + cursor + 8, 4, big);
        cursor += 12;
        uint64_t padded_name = (name_size + 3u) & ~(uint64_t)3u;
        if (padded_name > size - cursor) {
            gak_format_fail("truncated ELF note name"); return 0;
        }
        const uint8_t *name = bytes + offset + cursor;
        cursor += padded_name;
        uint64_t padded_data = (data_size + 3u) & ~(uint64_t)3u;
        if (padded_data > size - cursor) {
            gak_format_fail("truncated ELF note data"); return 0;
        }
        if (kind == 0x46494c45u &&
            ((name_size == 5 && memcmp(name, "CORE\0", 5) == 0) ||
             (name_size == 4 && memcmp(name, "CORE", 4) == 0))) {
            result->core_count++;
            result->core_offset = offset + cursor;
            result->core_size = data_size;
        }
        if (kind == 6u &&
            ((name_size == 5 && memcmp(name, "CORE\0", 5) == 0) ||
             (name_size == 4 && memcmp(name, "CORE", 4) == 0))) {
            result->auxv_count++;
            result->auxv_offset = offset + cursor;
            result->auxv_size = data_size;
        }
        if (result->check_prstatus && kind == 1u &&
            ((name_size == 5 && memcmp(name, "CORE\0", 5) == 0) ||
             (name_size == 4 && memcmp(name, "CORE", 4) == 0))) {
            if (data_size != 336u) {
                gak_format_fail("invalid x86-64 ELF NT_PRSTATUS length"); return 0;
            }
            if (result->select_prstatus && result->prstatus_count == result->prstatus_index) {
                result->prstatus_offset = offset + cursor;
                result->prstatus_size = data_size;
            }
            result->prstatus_count++;
        }
        if (selected >= 0 && (uint64_t)selected == result->count) {
            result->name = name;
            result->name_size = name_size;
            result->kind = kind;
            result->offset = offset + cursor;
            result->size = data_size;
        }
        result->count++;
        cursor += padded_data;
    }
    return 1;
}

static int gak_elf_note_scan(const void *value, int64_t selected,
                             GakElfNoteSelection *result) {
    const GakFormat *format = value;
    if (!format || format->kind != 2) {
        gak_format_fail("ELF notes require an ELF image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    uint64_t total_bytes = 0;
    for (uint64_t index = 0; index < format->program_count; index++) {
        uint64_t at = format->program_table + index * format->program_stride;
        if (gak_number(bytes, at, 4, big) != 4) continue;
        uint64_t offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        uint64_t size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        if (!gak_elf_note_region(bytes, length, offset, size, big,
                                 selected, result, &total_bytes)) return 0;
    }
    for (uint64_t index = 1; index < format->sections; index++) {
        uint64_t at = format->section_table + index * format->section_stride;
        if (gak_number(bytes, at + 4, 4, big) != 7) continue;
        uint64_t offset = gak_number(bytes, at + (width == 4 ? 16 : 24), width, big);
        uint64_t size = gak_number(bytes, at + (width == 4 ? 20 : 32), width, big);
        if (!size) continue;
        uint64_t end = offset + size;
        int covered = 0;
        for (uint64_t program = 0; program < format->program_count; program++) {
            uint64_t ph = format->program_table + program * format->program_stride;
            if (gak_number(bytes, ph, 4, big) != 4) continue;
            uint64_t first = gak_number(bytes, ph + (width == 4 ? 4 : 8), width, big);
            uint64_t count = gak_number(bytes, ph + (width == 4 ? 16 : 32), width, big);
            if (first <= offset && count <= UINT64_MAX - first &&
                end >= offset && end <= first + count) {
                covered = 1; break;
            }
        }
        if (covered) continue;
        if (!gak_elf_note_region(bytes, length, offset, size, big,
                                 selected, result, &total_bytes)) return 0;
    }
    if (selected >= 0 && (uint64_t)selected >= result->count) {
        gak_format_fail("ELF note index out of range"); return 0;
    }
    return 1;
}

int64_t gak_native_formats_note_count(const void *value) {
    gak_formats_error = NULL;
    GakElfNoteSelection result = {0};
    if (!gak_elf_note_scan(value, -1, &result)) return -1;
    return (int64_t)result.count;
}

void *gak_native_formats_note_name(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakElfNoteSelection result = {0};
    if (index < 0 || !gak_elf_note_scan(value, index, &result)) {
        if (!gak_formats_error) gak_format_fail("ELF note index out of range");
        return NULL;
    }
    uint64_t size = result.name_size;
    if (size && result.name[size - 1] == 0) size--;
    int printable = 1;
    for (uint64_t at = 0; at < size; at++) {
        if (result.name[at] < 0x20 || result.name[at] > 0x7e) {
            printable = 0; break;
        }
    }
    if (printable) return gak_format_box((const char *)result.name, (size_t)size);
    static const char digits[] = "0123456789abcdef";
    char *hex = malloc((size_t)(4 + size * 2));
    if (!hex) { gak_format_fail("native allocation failed"); return NULL; }
    memcpy(hex, "hex:", 4);
    for (uint64_t at = 0; at < size; at++) {
        hex[4 + at * 2] = digits[result.name[at] >> 4];
        hex[5 + at * 2] = digits[result.name[at] & 15];
    }
    void *box = gak_format_box(hex, (size_t)(4 + size * 2));
    free(hex);
    return box;
}

uint64_t gak_native_formats_note_number(const void *value, int64_t index,
                                         int64_t part) {
    gak_formats_error = NULL;
    GakElfNoteSelection result = {0};
    if (index < 0 || part < 0 || part > 2 ||
        !gak_elf_note_scan(value, index, &result)) {
        if (!gak_formats_error) gak_format_fail("ELF note index out of range");
        return 0;
    }
    return part == 0 ? result.kind : part == 1 ? result.offset : result.size;
}

void *gak_native_formats_note_data(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakElfNoteSelection result = {0};
    if (index < 0 || !gak_elf_note_scan(value, index, &result)) {
        if (!gak_formats_error) gak_format_fail("ELF note index out of range");
        return NULL;
    }
    return gak_format_range(value, result.offset, result.offset + result.size, 0, 0);
}

typedef struct {
    uint64_t count;
    uint64_t page_size;
    uint64_t start;
    uint64_t end;
    uint64_t file_offset;
    const uint8_t *path;
    uint64_t path_size;
    int present;
    int64_t lookup_index;
} GakCoreFileSelection;

static int gak_core_file_scan(const void *value, int64_t selected,
                              const uint64_t *address,
                              GakCoreFileSelection *result) {
    const GakFormat *format = value;
    if (!format || format->kind != 2 || format->file_type != 4) {
        gak_format_fail("ELF core file mappings require an ELF core image"); return 0;
    }
    GakElfNoteSelection note = {0};
    if (!gak_elf_note_scan(value, -1, &note)) return 0;
    if (note.core_count > 1) {
        gak_format_fail("multiple ELF NT_FILE notes"); return 0;
    }
    if (!note.core_count) {
        if (selected >= 0) {
            gak_format_fail("ELF core has no NT_FILE note"); return 0;
        }
        return 1;
    }
    result->present = 1;
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start + note.core_offset;
    uint64_t size = note.core_size;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    if (size < 2u * width) {
        gak_format_fail("truncated ELF NT_FILE header"); return 0;
    }
    uint64_t count = gak_number(bytes, 0, width, big);
    if (count > 100000u) {
        gak_format_fail("ELF NT_FILE mapping limit exceeded"); return 0;
    }
    uint64_t page_size = gak_number(bytes, width, width, big);
    if (!page_size) {
        gak_format_fail("ELF NT_FILE page size is zero"); return 0;
    }
    uint64_t names_at = (2u + count * 3u) * width;
    if (names_at > size) {
        gak_format_fail("truncated ELF NT_FILE mappings"); return 0;
    }
    result->count = count;
    result->page_size = page_size;
    result->lookup_index = -1;
    uint64_t path_at = names_at;
    for (uint64_t index = 0; index < count; index++) {
        uint64_t at = (2u + 3u * index) * width;
        uint64_t start = gak_number(bytes, at, width, big);
        uint64_t end = gak_number(bytes, at + width, width, big);
        uint64_t pages = gak_number(bytes, at + 2u * width, width, big);
        if (start >= end) {
            gak_format_fail("invalid ELF NT_FILE mapping range"); return 0;
        }
        if (pages > UINT64_MAX / page_size) {
            gak_format_fail("ELF NT_FILE file offset overflow"); return 0;
        }
        const uint8_t *path = bytes + path_at;
        const uint8_t *terminator = memchr(path, 0, (size_t)(size - path_at));
        if (!terminator) {
            gak_format_fail("unterminated ELF NT_FILE path"); return 0;
        }
        uint64_t path_size = (uint64_t)(terminator - path);
        path_at += path_size + 1u;
        if (selected >= 0 && (uint64_t)selected == index) {
            result->start = start;
            result->end = end;
            result->file_offset = pages * page_size;
            result->path = path;
            result->path_size = path_size;
        }
        if (address && result->lookup_index < 0 &&
            start <= *address && *address < end) {
            result->lookup_index = (int64_t)index;
        }
    }
    if (path_at != size) {
        gak_format_fail("ELF NT_FILE has trailing bytes"); return 0;
    }
    if (selected >= 0 && (uint64_t)selected >= count) {
        gak_format_fail("ELF core file mapping index out of range"); return 0;
    }
    return 1;
}

int64_t gak_native_formats_core_file_count(const void *value) {
    gak_formats_error = NULL;
    GakCoreFileSelection result = {0};
    if (!gak_core_file_scan(value, -1, NULL, &result)) return -1;
    return (int64_t)result.count;
}

typedef struct {
    uint64_t count;
    uint64_t tag;
    uint64_t value;
    int present;
    int found;
} GakCoreAuxvSelection;

static int gak_core_auxv_scan(const void *value, int64_t selected,
                              const uint64_t *tag, GakCoreAuxvSelection *result) {
    const GakFormat *format = value;
    if (!format || format->kind != 2 || format->file_type != 4) {
        gak_format_fail("ELF core auxiliary vector requires an ELF core image"); return 0;
    }
    GakElfNoteSelection note = {0};
    if (!gak_elf_note_scan(value, -1, &note)) return 0;
    if (note.auxv_count > 1) {
        gak_format_fail("multiple ELF NT_AUXV notes"); return 0;
    }
    if (!note.auxv_count) {
        if (selected >= 0 || tag) {
            gak_format_fail("ELF core has no NT_AUXV note"); return 0;
        }
        return 1;
    }
    result->present = 1;
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start + note.auxv_offset;
    uint64_t size = note.auxv_size;
    unsigned width = format->bits == 32 ? 4 : 8;
    uint64_t stride = 2u * width;
    int big = format->big_endian != 0;
    if (size < stride || size % stride != 0) {
        gak_format_fail("invalid ELF NT_AUXV length"); return 0;
    }
    if (size / stride > 100001u) {
        gak_format_fail("ELF NT_AUXV entry limit exceeded"); return 0;
    }
    int terminated = 0;
    for (uint64_t at = 0; at < size; at += stride) {
        uint64_t entry_tag = gak_number(bytes, at, width, big);
        uint64_t entry_value = gak_number(bytes, at + width, width, big);
        if (!entry_tag) {
            if (at + stride != size) {
                gak_format_fail("ELF NT_AUXV has entries after terminator"); return 0;
            }
            terminated = 1;
            break;
        }
        if (selected >= 0 && (uint64_t)selected == result->count) {
            result->tag = entry_tag;
            result->value = entry_value;
            result->found = 1;
        }
        if (tag && !result->found && *tag == entry_tag) {
            result->tag = entry_tag;
            result->value = entry_value;
            result->found = 1;
        }
        result->count++;
    }
    if (!terminated) {
        gak_format_fail("ELF NT_AUXV has no terminator"); return 0;
    }
    if ((selected >= 0 || tag) && !result->found) {
        gak_format_fail(tag ? "ELF core auxiliary vector tag not found" :
                              "ELF core auxiliary vector index out of range"); return 0;
    }
    return 1;
}

int64_t gak_native_formats_core_auxv_count(const void *value) {
    gak_formats_error = NULL;
    GakCoreAuxvSelection result = {0};
    if (!gak_core_auxv_scan(value, -1, NULL, &result)) return -1;
    return (int64_t)result.count;
}

static int gak_core_thread_scan(const void *value, int64_t index,
                                GakElfNoteSelection *note) {
    const GakFormat *format = value;
    if (!format || format->kind != 2 || format->file_type != 4 ||
        format->bits != 64 || format->machine != 62 || format->big_endian) {
        gak_format_fail("x86-64 ELF core required for thread registers"); return 0;
    }
    if (index >= 0) {
        note->select_prstatus = 1;
        note->prstatus_index = (uint64_t)index;
    }
    note->check_prstatus = 1;
    if (!gak_elf_note_scan(value, -1, note)) return 0;
    if (index >= 0 && (uint64_t)index >= note->prstatus_count) {
        gak_format_fail("ELF core thread index out of range"); return 0;
    }
    return 1;
}

int64_t gak_native_formats_core_thread_count(const void *value) {
    gak_formats_error = NULL;
    GakElfNoteSelection note = {0};
    if (!gak_core_thread_scan(value, -1, &note)) return -1;
    return (int64_t)note.prstatus_count;
}

int64_t gak_native_formats_core_thread_number(const void *value,
                                               int64_t index, int64_t part) {
    gak_formats_error = NULL;
    if (index < 0 || part < 0 || part > 1) {
        gak_format_fail("ELF core thread index out of range"); return -1;
    }
    GakElfNoteSelection note = {0};
    if (!gak_core_thread_scan(value, index, &note)) return -1;
    const GakFormat *format = value;
    const GakSourceHead *source = format->source;
    const uint8_t *data = source->backing + 8 + source->start + note.prstatus_offset;
    uint32_t raw = (uint32_t)gak_number(data, part == 0 ? 32 : 12,
                                         part == 0 ? 4 : 2, 0);
    return part == 0 ? (int64_t)(int32_t)raw : (int64_t)(int16_t)raw;
}

uint64_t gak_native_formats_core_thread_register(const void *value,
                                                   int64_t index, const void *name) {
    gak_formats_error = NULL;
    if (index < 0) {
        gak_format_fail("ELF core thread index out of range"); return 0;
    }
    static const char *const names[27] = {
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax",
        "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "rflags", "rsp", "ss",
        "fs_base", "gs_base", "ds", "es", "fs", "gs"
    };
    int64_t register_index = -1;
    for (int64_t candidate = 0; candidate < 27; candidate++) {
        if (gak_format_name(name, names[candidate])) {
            register_index = candidate;
            break;
        }
    }
    if (register_index < 0) {
        gak_format_fail("unknown x86-64 core register"); return 0;
    }
    GakElfNoteSelection note = {0};
    if (!gak_core_thread_scan(value, index, &note)) return 0;
    const GakFormat *format = value;
    const GakSourceHead *source = format->source;
    const uint8_t *data = source->backing + 8 + source->start + note.prstatus_offset;
    return gak_number(data, 112u + (uint64_t)register_index * 8u, 8, 0);
}

uint64_t gak_native_formats_core_auxv_number(const void *value, int64_t index,
                                              int64_t part) {
    gak_formats_error = NULL;
    GakCoreAuxvSelection result = {0};
    if (index < 0 || part < 0 || part > 1) {
        gak_format_fail("ELF core auxiliary vector index out of range"); return 0;
    }
    if (!gak_core_auxv_scan(value, index, NULL, &result)) return 0;
    return part == 0 ? result.tag : result.value;
}

uint64_t gak_native_formats_core_auxv_find(const void *value, uint64_t tag) {
    gak_formats_error = NULL;
    GakCoreAuxvSelection result = {0};
    if (!gak_core_auxv_scan(value, -1, &tag, &result)) return 0;
    return result.value;
}

uint64_t gak_native_formats_core_file_page_size(const void *value) {
    gak_formats_error = NULL;
    GakCoreFileSelection result = {0};
    if (!gak_core_file_scan(value, -1, NULL, &result)) return 0;
    if (!result.present) {
        gak_format_fail("ELF core has no NT_FILE note"); return 0;
    }
    return result.page_size;
}

int64_t gak_native_formats_core_file_index_at_address(const void *value,
                                                       uint64_t address) {
    gak_formats_error = NULL;
    GakCoreFileSelection result = {0};
    if (!gak_core_file_scan(value, -1, &address, &result)) return -1;
    if (!result.present) {
        gak_format_fail("ELF core has no NT_FILE note"); return -1;
    }
    if (result.lookup_index < 0) {
        gak_format_fail("ELF core address has no file mapping"); return -1;
    }
    return result.lookup_index;
}

uint64_t gak_native_formats_core_file_number(const void *value, int64_t index,
                                              int64_t part) {
    gak_formats_error = NULL;
    GakCoreFileSelection result = {0};
    if (index < 0 || part < 0 || part > 2 ||
        !gak_core_file_scan(value, index, NULL, &result)) {
        if (!gak_formats_error) gak_format_fail("ELF core file mapping index out of range");
        return 0;
    }
    return part == 0 ? result.start : part == 1 ? result.end : result.file_offset;
}

void *gak_native_formats_core_file_path(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakCoreFileSelection result = {0};
    if (index < 0 || !gak_core_file_scan(value, index, NULL, &result)) {
        if (!gak_formats_error) gak_format_fail("ELF core file mapping index out of range");
        return NULL;
    }
    int printable = 1;
    for (uint64_t at = 0; at < result.path_size; at++) {
        if (result.path[at] < 0x20 || result.path[at] > 0x7e) {
            printable = 0; break;
        }
    }
    if (printable) return gak_format_box((const char *)result.path, (size_t)result.path_size);
    static const char digits[] = "0123456789abcdef";
    char *hex = malloc((size_t)(4 + result.path_size * 2));
    if (!hex) { gak_format_fail("native allocation failed"); return NULL; }
    memcpy(hex, "hex:", 4);
    for (uint64_t at = 0; at < result.path_size; at++) {
        hex[4 + at * 2] = digits[result.path[at] >> 4];
        hex[5 + at * 2] = digits[result.path[at] & 15];
    }
    void *box = gak_format_box(hex, (size_t)(4 + result.path_size * 2));
    free(hex);
    return box;
}

void *gak_native_formats_summary(const void *value) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format) { gak_format_fail("invalid Format"); return NULL; }
    const char *name = format->kind == 1
        ? (format->bits == 32 ? "PE32" : "PE32+")
        : (format->bits == 32 ? "ELF32" : "ELF64");
    const char *order = format->big_endian ? "big-endian" : "little-endian";
    const char *entry_kind = format->kind == 1 ? "rva" : "va";
    uint64_t header_end = format->kind == 1 ? 0 : (format->bits == 32 ? 52 : 64);
    uint64_t section_end = format->section_table + format->sections * format->section_stride;
    uint64_t program_end = format->program_table + format->program_count * format->program_stride;
    if (section_end > header_end) header_end = section_end;
    if (program_end > header_end) header_end = program_end;
    char text[256];
    int length = snprintf(text, sizeof(text),
        "%s %s machine=0x%04llx entry_%s=0x%llx sections=%llu header=[0..%llu)",
        name, order, (unsigned long long)format->machine, entry_kind,
        (unsigned long long)format->entry, (unsigned long long)format->sections,
        (unsigned long long)header_end);
    if (length < 0 || (size_t)length >= sizeof(text)) {
        gak_format_fail("format summary exceeds native limit"); return NULL;
    }
    return gak_format_box(text, (size_t)length);
}

void *gak_native_formats_section_name(const void *value) {
    const GakSection *section = value;
    gak_formats_error = NULL;
    if (!section) { gak_format_fail("invalid Section"); return NULL; }
    const GakFormat *format = section->format;
    const GakSourceHead *source = section->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t at = format->section_table + section->index * format->section_stride;
    const uint8_t *raw;
    size_t length;
    if (format->kind == 1) {
        raw = bytes + at;
        length = 0;
        while (length < 8 && raw[length]) length++;
    } else {
        if (!format->name_table_available) {
            gak_format_fail("section name unavailable in captured Source"); return NULL;
        }
        uint64_t name_index = gak_number(bytes, at, 4, format->big_endian != 0);
        if (name_index >= format->name_table_size) {
            gak_format_fail("section name unavailable in captured Source"); return NULL;
        }
        raw = bytes + format->name_table_offset + name_index;
        uint64_t remaining = format->name_table_size - name_index;
        length = 0;
        while ((uint64_t)length < remaining && raw[length]) length++;
        if ((uint64_t)length == remaining) {
            gak_format_fail("section name unavailable in captured Source"); return NULL;
        }
    }
    if (length > 1024u * 1024u) {
        gak_format_fail("section name exceeds native limit"); return NULL;
    }
    size_t escaped = 0;
    for (size_t index = 0; index < length; index++)
        escaped += raw[index] >= 0x20 && raw[index] <= 0x7e ? 1u : 4u;
    if (escaped > 64u * 1024u * 1024u - 8u ||
        format_memory > 64u * 1024u * 1024u - 8u - escaped) {
        gak_format_fail("format memory limit"); return NULL;
    }
    uint8_t *box = malloc(escaped + 8);
    if (!box) { gak_format_fail("native allocation failed"); return NULL; }
    uint64_t wide = (uint64_t)escaped;
    memcpy(box, &wide, 8);
    static const char digits[] = "0123456789abcdef";
    size_t cursor = 8;
    for (size_t index = 0; index < length; index++) {
        uint8_t byte = raw[index];
        if (byte >= 0x20 && byte <= 0x7e) box[cursor++] = byte;
        else {
            box[cursor++] = '\\'; box[cursor++] = 'x';
            box[cursor++] = digits[byte >> 4]; box[cursor++] = digits[byte & 15];
        }
    }
    format_memory += escaped + 8;
    return box;
}

void *gak_native_formats_section_display_name(const void *value) {
    const uint8_t *name = gak_native_formats_section_name(value);
    static const char fallback[] = "<name unavailable>";
    const uint8_t *characters;
    size_t length;
    if (name) {
        uint64_t wide;
        memcpy(&wide, name, 8);
        length = (size_t)wide;
        characters = name + 8;
    } else {
        static const char unavailable[] = "section name unavailable in captured Source";
        if (error_text.length != sizeof(unavailable) - 1u ||
            memcmp(error_text.text, unavailable, sizeof(unavailable) - 1u) != 0)
            return NULL;
        gak_formats_error = NULL;
        characters = (const uint8_t *)fallback;
        length = sizeof(fallback) - 1u;
    }
    size_t escaped = length;
    for (size_t index = 0; index < length; index++)
        if (characters[index] == '\\' || characters[index] == '"') escaped++;
    if (escaped > 64u * 1024u * 1024u - 8u ||
        format_memory > 64u * 1024u * 1024u - 8u - escaped) {
        gak_format_fail("format memory limit"); return NULL;
    }
    uint8_t *box = malloc(escaped + 8u);
    if (!box) { gak_format_fail("native allocation failed"); return NULL; }
    uint64_t wide = (uint64_t)escaped;
    memcpy(box, &wide, 8);
    size_t cursor = 8;
    for (size_t index = 0; index < length; index++) {
        uint8_t ch = characters[index];
        if (ch == '\\' || ch == '"') box[cursor++] = '\\';
        box[cursor++] = ch;
    }
    format_memory += escaped + 8u;
    return box;
}

static void *gak_format_hex(uint64_t value) {
    char text[32];
    int length = snprintf(text, sizeof(text), "0x%llx", (unsigned long long)value);
    if (length < 0 || (size_t)length >= sizeof(text)) {
        gak_format_fail("invalid section address"); return NULL;
    }
    return gak_format_box(text, (size_t)length);
}

void *gak_native_formats_section_address(const void *value) {
    return gak_format_hex(((const GakSection *)value)->virtual_address);
}
uint64_t gak_native_formats_section_address_u64(const void *value) {
    return ((const GakSection *)value)->virtual_address;
}
void *gak_native_formats_section_flags(const void *value) {
    return gak_format_hex(((const GakSection *)value)->flags);
}
uint64_t gak_native_formats_section_flags_u64(const void *value) {
    return ((const GakSection *)value)->flags;
}
uint64_t gak_native_formats_section_offset(const void *value) { return ((const GakSection *)value)->file_offset; }
uint64_t gak_native_formats_section_size(const void *value) { return ((const GakSection *)value)->file_size; }
uint64_t gak_native_formats_section_virtual_size(const void *value) { return ((const GakSection *)value)->virtual_size; }
uint64_t gak_native_formats_section_writable(const void *value) { return ((const GakSection *)value)->writable; }
uint64_t gak_native_formats_section_executable(const void *value) { return ((const GakSection *)value)->executable; }

void *gak_native_formats_section_data(const void *value) {
    const GakSection *section = value;
    gak_formats_error = NULL;
    if (!section || !section->file_backed) {
        gak_format_fail("section has no file-backed bytes"); return NULL;
    }
    uint64_t length = section->source->end - section->source->start;
    if (!gak_span(length, section->file_offset, section->file_size)) {
        gak_format_fail("section data outside captured Source"); return NULL;
    }
    return (void *)section;
}

static GakFormatRange *gak_format_range(const GakFormat *format,
                                        uint64_t start, uint64_t end,
                                        uint64_t address_kind, uint64_t address) {
    if (format_memory > 64u * 1024u * 1024u - sizeof(GakFormatRange)) {
        gak_format_fail("format memory limit"); return NULL;
    }
    GakFormatRange *range = malloc(sizeof(*range));
    if (!range) { gak_format_fail("native allocation failed"); return NULL; }
    *range = (GakFormatRange){format->source, start, end, address_kind, address};
    format_memory += sizeof(*range);
    return range;
}

void *gak_native_formats_load_data(const void *value, int64_t index) {
    const GakFormat *format = value;
    const uint8_t *bytes;
    uint64_t at;
    if (!gak_elf_load_header(format, index, &bytes, &at)) return NULL;
    unsigned width = format->bits == 32 ? 4 : 8;
    uint64_t offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, format->big_endian);
    uint64_t size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, format->big_endian);
    uint64_t address = gak_number(bytes, at + (width == 4 ? 8 : 16), width, format->big_endian);
    if (size == 0) {
        gak_format_fail("ELF load segment has no file-backed bytes"); return NULL;
    }
    const GakSourceHead *source = format->source;
    if (!gak_span(source->end - source->start, offset, size)) {
        gak_format_fail("ELF load segment data outside captured Source"); return NULL;
    }
    return gak_format_range(format, offset, offset + size, 2, address);
}

static GakFormatRange *gak_pe_rva(const GakFormat *format, uint64_t rva,
                                  uint64_t count) {
    if (format->kind != 1) {
        gak_format_fail("formats.rva requires a PE image"); return NULL;
    }
    if (!count) { gak_format_fail("RVA view length must be positive"); return NULL; }
    if (rva > UINT64_MAX - count) {
        gak_format_fail("RVA range overflow"); return NULL;
    }
    uint64_t end = rva + count;
    if (end > (uint64_t)UINT32_MAX + 1u) {
        gak_format_fail("RVA range outside PE address space"); return NULL;
    }
    int mapped = 0;
    uint64_t file_start = 0, file_end = 0;
    if (format->headers_available && rva < format->headers_size) {
        if (end > format->headers_size) {
            gak_format_fail("RVA range crosses PE header boundary"); return NULL;
        }
        file_start = rva; file_end = end; mapped = 1;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    for (uint64_t index = 0; index < format->sections; index++) {
        uint64_t at = format->section_table + index * 40u;
        uint64_t virtual_size = gak_number(bytes, at + 8, 4, 0);
        uint64_t start = gak_number(bytes, at + 12, 4, 0);
        uint64_t raw_size = gak_number(bytes, at + 16, 4, 0);
        uint64_t raw_offset = gak_number(bytes, at + 20, 4, 0);
        uint64_t section_size = virtual_size > raw_size ? virtual_size : raw_size;
        uint64_t section_end = start + section_size;
        if (rva < start || rva >= section_end) continue;
        if (end > section_end) {
            gak_format_fail("RVA range crosses PE section boundary"); return NULL;
        }
        uint64_t within = rva - start;
        if (within + count > raw_size) {
            gak_format_fail("RVA range has no file-backed bytes"); return NULL;
        }
        if (mapped) { gak_format_fail("RVA maps to multiple PE regions"); return NULL; }
        file_start = raw_offset + within;
        file_end = file_start + count;
        mapped = 1;
    }
    if (!mapped) { gak_format_fail("RVA is not mapped to PE file bytes"); return NULL; }
    if (file_end > source->end - source->start) {
        gak_format_fail("RVA data outside captured Source"); return NULL;
    }
    return gak_format_range(format, file_start, file_end, 1, rva);
}

static int gak_pe_image_base(const GakFormat *format, uint64_t *base) {
    if (format->kind != 1) {
        gak_format_fail("formats.image_base requires a PE image"); return 0;
    }
    if (!format->image_base_width) {
        gak_format_fail("PE image base is unavailable"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    *base = gak_number(bytes, format->image_base_at,
                       (unsigned)format->image_base_width, 0);
    return 1;
}

static GakFormatRange *gak_pe_va_at(const GakFormat *format, uint64_t load_base,
                                    uint64_t va, uint64_t count) {
    if (count && va > UINT64_MAX - (count - 1)) {
        gak_format_fail("PE VA range overflow"); return NULL;
    }
    if (va < load_base) { gak_format_fail("PE VA is below load base"); return NULL; }
    GakFormatRange *range = gak_pe_rva(format, va - load_base, count);
    if (!range) return NULL;
    range->address_kind = 3;
    range->address = va;
    return range;
}

static GakFormatRange *gak_pe_va(const GakFormat *format, uint64_t va,
                                 uint64_t count) {
    uint64_t base;
    if (!gak_pe_image_base(format, &base)) return NULL;
    return gak_pe_va_at(format, base, va, count);
}

static GakFormatRange *gak_elf_va(const GakFormat *format, uint64_t va,
                                  uint64_t count) {
    if (format->kind != 2) {
        gak_format_fail("formats.va requires an ELF image"); return NULL;
    }
    if (!count) { gak_format_fail("VA view length must be positive"); return NULL; }
    if (va > UINT64_MAX - count) { gak_format_fail("VA range overflow"); return NULL; }
    uint64_t end = va + count;
    if (format->bits == 32 && end > (uint64_t)UINT32_MAX + 1u) {
        gak_format_fail("VA range outside ELF32 address space"); return NULL;
    }
    int mapped = 0;
    uint64_t file_start = 0, file_end = 0;
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    for (uint64_t index = 0; index < format->program_count; index++) {
        uint64_t at = format->program_table + index * format->program_stride;
        if (gak_number(bytes, at, 4, big) != 1) continue;
        uint64_t start = gak_number(bytes, at + (width == 4 ? 8 : 16), width, big);
        uint64_t memory_size = gak_number(bytes, at + (width == 4 ? 20 : 40), width, big);
        uint64_t segment_end = start + memory_size;
        if (va < start || va >= segment_end) continue;
        if (end > segment_end) {
            gak_format_fail("VA range crosses ELF load segment boundary"); return NULL;
        }
        uint64_t within = va - start;
        uint64_t raw_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        if (within > UINT64_MAX - count || within + count > raw_size) {
            gak_format_fail("VA range has no file-backed bytes"); return NULL;
        }
        uint64_t raw_offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        if (raw_offset > UINT64_MAX - within ||
            raw_offset + within > UINT64_MAX - count) {
            gak_format_fail("ELF file range overflow"); return NULL;
        }
        if (mapped) {
            gak_format_fail("VA maps to multiple ELF load segments"); return NULL;
        }
        file_start = raw_offset + within;
        file_end = file_start + count;
        mapped = 1;
    }
    if (!mapped) { gak_format_fail("VA is not mapped to ELF file bytes"); return NULL; }
    if (file_end > source->end - source->start) {
        gak_format_fail("VA data outside captured Source"); return NULL;
    }
    return gak_format_range(format, file_start, file_end, 2, va);
}

static GakFormatRange *gak_elf_va_at(const GakFormat *format, uint64_t load_bias,
                                     uint64_t va, uint64_t count) {
    if (count && va > UINT64_MAX - (count - 1)) {
        gak_format_fail("ELF VA range overflow"); return NULL;
    }
    if (va < load_bias) { gak_format_fail("ELF VA is below load bias"); return NULL; }
    GakFormatRange *range = gak_elf_va(format, va - load_bias, count);
    if (!range) return NULL;
    range->address = va;
    return range;
}

void *gak_native_formats_rva(const void *value, int64_t address, int64_t count) {
    gak_formats_error = NULL;
    if (address < 0) { gak_format_fail("RVA must not be negative"); return NULL; }
    if (count < 0) { gak_format_fail("RVA view length must not be negative"); return NULL; }
    return gak_pe_rva(value, (uint64_t)address, (uint64_t)count);
}

uint64_t gak_native_formats_image_base(const void *value) {
    gak_formats_error = NULL;
    uint64_t base = 0;
    gak_pe_image_base(value, &base);
    return base;
}

void *gak_native_formats_pe_va(const void *value, uint64_t address, int64_t count) {
    gak_formats_error = NULL;
    if (count < 0) { gak_format_fail("PE VA view length must not be negative"); return NULL; }
    return gak_pe_va(value, address, (uint64_t)count);
}

void *gak_native_formats_pe_va_at(const void *value, uint64_t load_base,
                                   uint64_t address, int64_t count) {
    gak_formats_error = NULL;
    if (count < 0) { gak_format_fail("PE VA view length must not be negative"); return NULL; }
    return gak_pe_va_at(value, load_base, address, (uint64_t)count);
}

void *gak_native_formats_va(const void *value, int64_t address, int64_t count) {
    gak_formats_error = NULL;
    if (address < 0) { gak_format_fail("VA must not be negative"); return NULL; }
    if (count < 0) { gak_format_fail("VA view length must not be negative"); return NULL; }
    return gak_elf_va(value, (uint64_t)address, (uint64_t)count);
}

void *gak_native_formats_va_u64(const void *value, uint64_t address, int64_t count) {
    gak_formats_error = NULL;
    if (count < 0) { gak_format_fail("VA view length must not be negative"); return NULL; }
    return gak_elf_va(value, address, (uint64_t)count);
}

void *gak_native_formats_elf_va_at(const void *value, uint64_t load_bias,
                                    uint64_t address, int64_t count) {
    gak_formats_error = NULL;
    if (count < 0) { gak_format_fail("VA view length must not be negative"); return NULL; }
    return gak_elf_va_at(value, load_bias, address, (uint64_t)count);
}

int64_t gak_native_formats_rva_offset(const void *value, int64_t address) {
    GakFormatRange *range = gak_native_formats_rva(value, address, 1);
    if (!range) return 0;
    int64_t offset = (int64_t)range->start;
    format_memory -= sizeof(*range);
    free(range);
    return offset;
}

int64_t gak_native_formats_pe_va_offset(const void *value, uint64_t address) {
    GakFormatRange *range = gak_native_formats_pe_va(value, address, 1);
    if (!range) return 0;
    int64_t offset = (int64_t)range->start;
    format_memory -= sizeof(*range);
    free(range);
    return offset;
}

int64_t gak_native_formats_pe_va_offset_at(const void *value, uint64_t load_base,
                                            uint64_t address) {
    GakFormatRange *range = gak_native_formats_pe_va_at(value, load_base, address, 1);
    if (!range) return 0;
    int64_t offset = (int64_t)range->start;
    format_memory -= sizeof(*range);
    free(range);
    return offset;
}

int64_t gak_native_formats_va_offset(const void *value, int64_t address) {
    GakFormatRange *range = gak_native_formats_va(value, address, 1);
    if (!range) return 0;
    int64_t offset = (int64_t)range->start;
    format_memory -= sizeof(*range);
    free(range);
    return offset;
}

int64_t gak_native_formats_va_offset_u64(const void *value, uint64_t address) {
    GakFormatRange *range = gak_native_formats_va_u64(value, address, 1);
    if (!range) return 0;
    int64_t offset = (int64_t)range->start;
    format_memory -= sizeof(*range);
    free(range);
    return offset;
}

int64_t gak_native_formats_elf_va_offset_at(const void *value, uint64_t load_bias,
                                             uint64_t address) {
    GakFormatRange *range = gak_native_formats_elf_va_at(value, load_bias, address, 1);
    if (!range) return 0;
    int64_t offset = (int64_t)range->start;
    format_memory -= sizeof(*range);
    free(range);
    return offset;
}

static uint64_t gak_native_formats_offset_address(const void *value, int64_t offset,
                                                   int pe, int unsigned_result) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (format->kind != (pe ? 1 : 2)) {
        gak_format_fail(pe ? "formats.offset_rva requires a PE image"
                           : "formats.offset_va requires an ELF image");
        return 0;
    }
    if (offset < 0) {
        gak_format_fail(pe ? "PE file offset must not be negative"
                           : "ELF file offset must not be negative");
        return 0;
    }
    const GakSourceHead *source = format->source;
    uint64_t file_offset = (uint64_t)offset;
    if (file_offset >= source->end - source->start) {
        gak_format_fail(pe ? "PE file offset outside captured Source"
                           : "ELF file offset outside captured Source");
        return 0;
    }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t address = 0;
    int mapped = 0;
    if (pe) {
        if (format->headers_available && file_offset < format->headers_size) {
            address = file_offset;
            mapped = 1;
        }
        for (uint64_t index = 0; index < format->sections; index++) {
            uint64_t at = format->section_table + index * 40u;
            uint64_t raw_size = gak_number(bytes, at + 16, 4, 0);
            uint64_t raw_offset = gak_number(bytes, at + 20, 4, 0);
            if (file_offset < raw_offset || file_offset - raw_offset >= raw_size) continue;
            if (mapped) { gak_format_fail("PE file offset maps to multiple regions"); return 0; }
            uint64_t start = gak_number(bytes, at + 12, 4, 0);
            address = start + file_offset - raw_offset;
            mapped = 1;
        }
    } else {
        unsigned width = format->bits == 32 ? 4 : 8;
        int big = format->big_endian != 0;
        for (uint64_t index = 0; index < format->program_count; index++) {
            uint64_t at = format->program_table + index * format->program_stride;
            if (gak_number(bytes, at, 4, big) != 1) continue;
            uint64_t raw_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
            uint64_t memory_size = gak_number(bytes, at + (width == 4 ? 20 : 40), width, big);
            uint64_t raw_offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
            if (file_offset < raw_offset || file_offset - raw_offset >= raw_size ||
                file_offset - raw_offset >= memory_size) continue;
            if (mapped) { gak_format_fail("ELF file offset maps to multiple load segments"); return 0; }
            uint64_t start = gak_number(bytes, at + (width == 4 ? 8 : 16), width, big);
            uint64_t within = file_offset - raw_offset;
            if (start > UINT64_MAX - within) {
                gak_format_fail("ELF segment VA overflow"); return 0;
            }
            address = start + within;
            mapped = 1;
        }
    }
    if (!mapped) {
        gak_format_fail(pe ? "PE file offset is not mapped to an RVA"
                           : "ELF file offset is not mapped to a VA");
        return 0;
    }
    if (!unsigned_result && address > INT64_MAX) {
        gak_format_fail(pe ? "PE RVA out of range" : "ELF VA out of range");
        return 0;
    }
    GakFormatRange *range = pe ? gak_pe_rva(format, address, 1)
                               : gak_elf_va(format, address, 1);
    if (!range) return 0;
    int valid = range->start == file_offset;
    format_memory -= sizeof(*range);
    free(range);
    if (!valid) {
        gak_format_fail(pe ? "PE file offset has ambiguous RVA mapping"
                           : "ELF file offset has ambiguous VA mapping");
        return 0;
    }
    return address;
}

int64_t gak_native_formats_offset_rva(const void *value, int64_t offset) {
    return (int64_t)gak_native_formats_offset_address(value, offset, 1, 0);
}

int64_t gak_native_formats_offset_va(const void *value, int64_t offset) {
    return (int64_t)gak_native_formats_offset_address(value, offset, 0, 0);
}

uint64_t gak_native_formats_offset_va_u64(const void *value, int64_t offset) {
    return gak_native_formats_offset_address(value, offset, 0, 1);
}

uint64_t gak_native_formats_offset_elf_va_at(const void *value, uint64_t load_bias,
                                              int64_t offset) {
    uint64_t linked_va = gak_native_formats_offset_va_u64(value, offset);
    if (gak_formats_error) return 0;
    if (load_bias > UINT64_MAX - linked_va) {
        gak_format_fail("ELF VA overflow"); return 0;
    }
    return load_bias + linked_va;
}

uint64_t gak_native_formats_offset_pe_va(const void *value, int64_t offset) {
    int64_t rva = gak_native_formats_offset_rva(value, offset);
    if (gak_formats_error) return 0;
    uint64_t base;
    if (!gak_pe_image_base(value, &base)) return 0;
    if (base > UINT64_MAX - (uint64_t)rva) {
        gak_format_fail("PE VA overflow"); return 0;
    }
    return base + (uint64_t)rva;
}

uint64_t gak_native_formats_offset_pe_va_at(const void *value, uint64_t load_base,
                                             int64_t offset) {
    int64_t rva = gak_native_formats_offset_rva(value, offset);
    if (gak_formats_error) return 0;
    if (load_base > UINT64_MAX - (uint64_t)rva) {
        gak_format_fail("PE VA overflow"); return 0;
    }
    return load_base + (uint64_t)rva;
}

void *gak_native_formats_entry_view(const void *value, int64_t count) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (count < 0) { gak_format_fail("entry view length must not be negative"); return NULL; }
    return format->kind == 1
        ? gak_pe_rva(format, format->entry, (uint64_t)count)
        : gak_elf_va(format, format->entry, (uint64_t)count);
}

/* out: Source, file start, file end, x86 bitness, entry address, address kind, Format. */
static int gak_x86_entry_info(const void *value, uint64_t out[7], int full_region) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || !out) {
        gak_format_fail("invalid Format for asm.entry"); return 0;
    }
    if (!((format->kind == 1 && !format->big_endian &&
           ((format->bits == 32 && format->machine == 0x014c) ||
            (format->bits == 64 && format->machine == 0x8664))) ||
          (format->kind == 2 && !format->big_endian &&
           ((format->bits == 32 && format->machine == 3) ||
            (format->bits == 64 && format->machine == 62))))) {
        gak_format_fail("asm.entry supports only matching little-endian x86 PE/ELF images");
        return 0;
    }
    GakFormatRange *first = format->kind == 1
        ? gak_pe_rva(format, format->entry, 1)
        : gak_elf_va(format, format->entry, 1);
    if (!first) return 0;
    uint64_t start = first->start;
    format_memory -= sizeof(*first);
    free(first);
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t remaining = 0;
    int found = 0;
    if (format->kind == 1) {
        for (uint64_t index = 0; index < format->sections; index++) {
            uint64_t at = format->section_table + index * 40u;
            uint64_t virtual_size = gak_number(bytes, at + 8, 4, 0);
            uint64_t va = gak_number(bytes, at + 12, 4, 0);
            uint64_t raw_size = gak_number(bytes, at + 16, 4, 0);
            uint64_t size = virtual_size > raw_size ? virtual_size : raw_size;
            if (format->entry < va || format->entry - va >= size) continue;
            if (!(gak_number(bytes, at + 36, 4, 0) & 0x20000000u)) {
                gak_format_fail("PE entry section is not executable"); return 0;
            }
            remaining = raw_size - (format->entry - va);
            found = 1;
            break;
        }
        if (!found) { gak_format_fail("PE entry is not in an executable section"); return 0; }
    } else {
        unsigned width = format->bits == 32 ? 4 : 8;
        for (uint64_t index = 0; index < format->program_count; index++) {
            uint64_t at = format->program_table + index * format->program_stride;
            if (gak_number(bytes, at, 4, 0) != 1) continue;
            uint64_t va = gak_number(bytes, at + (width == 4 ? 8 : 16), width, 0);
            uint64_t memory_size = gak_number(bytes, at + (width == 4 ? 20 : 40), width, 0);
            if (format->entry < va || format->entry - va >= memory_size) continue;
            uint64_t flags = gak_number(bytes, at + (width == 4 ? 24 : 4), 4, 0);
            if (!(flags & 1)) {
                gak_format_fail("ELF entry load segment is not executable"); return 0;
            }
            uint64_t raw_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, 0);
            remaining = raw_size - (format->entry - va);
            found = 1;
            break;
        }
        if (!found) { gak_format_fail("ELF entry is not in an executable load segment"); return 0; }
    }
    uint64_t captured = source->end - source->start - start;
    if (remaining > captured) remaining = captured;
    if (!full_region) {
        if (remaining > 15) remaining = 15;
        GakFormatRange *window = format->kind == 1
            ? gak_pe_rva(format, format->entry, remaining)
            : gak_elf_va(format, format->entry, remaining);
        if (!window) return 0;
        int valid = window->start == start && window->end == start + remaining;
        format_memory -= sizeof(*window);
        free(window);
        if (!valid) { gak_format_fail("entry file range is not contiguous"); return 0; }
    }
    out[0] = (uint64_t)(uintptr_t)source;
    out[1] = start;
    out[2] = start + remaining;
    out[3] = format->bits;
    out[4] = format->entry;
    out[5] = format->kind;
    out[6] = (uint64_t)(uintptr_t)format;
    return 1;
}

int gak_native_formats_x86_entry_info(const void *value, uint64_t out[7]) {
    return gak_x86_entry_info(value, out, 0);
}

int gak_native_formats_x86_entry_region_info(const void *value, uint64_t out[7]) {
    return gak_x86_entry_info(value, out, 1);
}

int gak_native_formats_x86_instruction_range(const void *value, uint64_t ip,
                                              uint64_t size, uint64_t file_start) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || !size) {
        gak_format_fail("invalid x86 instruction range"); return 0;
    }
    GakFormatRange *mapped = format->kind == 1
        ? gak_pe_rva(format, ip, size)
        : gak_elf_va(format, ip, size);
    if (!mapped) return 0;
    int valid = mapped->start == file_start && mapped->end == file_start + size;
    format_memory -= sizeof(*mapped);
    free(mapped);
    if (!valid) {
        gak_format_fail("instruction bytes do not map to the expected file range");
        return 0;
    }
    return 1;
}

void *gak_native_formats_overlay(const void *value) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    const GakSourceHead *source = format->source;
    uint64_t length = source->end - source->start;
    if (format->declared_file_end > length) {
        gak_format_fail("declared binary extent outside captured Source"); return NULL;
    }
    return gak_format_range(format, format->declared_file_end, length, 0, 0);
}

typedef struct {
    uint64_t count;
    uint64_t offset;
    uint64_t size;
    uint64_t revision;
    uint64_t kind;
} GakCertificateSelection;

static int gak_pe_certificate_scan(const GakFormat *format, int64_t selected,
                                   GakCertificateSelection *result) {
    if (format->kind != 1) {
        gak_format_fail("PE certificates require a PE image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    uint64_t pe_offset = gak_number(bytes, 0x3c, 4, 0);
    uint64_t optional = pe_offset + 24;
    uint64_t optional_size = gak_number(bytes, pe_offset + 20, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t directory_offset = (format->bits == 32 ? 96 : 112) + 32;
    if (optional_size < count_offset + 4) {
        gak_format_fail("PE optional header has no data-directory count"); return 0;
    }
    if (gak_number(bytes, optional + count_offset, 4, 0) < 5) return 1;
    if (optional_size < directory_offset + 8) {
        gak_format_fail("PE certificate directory lies outside optional header"); return 0;
    }
    uint64_t start = gak_number(bytes, optional + directory_offset, 4, 0);
    uint64_t size = gak_number(bytes, optional + directory_offset + 4, 4, 0);
    if (!start && !size) return 1;
    if (!start || !size) {
        gak_format_fail("incomplete PE certificate directory"); return 0;
    }
    if (size > 16u * 1024u * 1024u) {
        gak_format_fail("PE certificate table exceeds 16777216 bytes"); return 0;
    }
    if (start % 8u) {
        gak_format_fail("PE certificate table is not 8-byte aligned"); return 0;
    }
    if (start < format->declared_file_end) {
        gak_format_fail("PE certificate table overlaps headers or sections"); return 0;
    }
    if (!gak_span(length, start, size)) {
        gak_format_fail("PE certificate table outside captured Source"); return 0;
    }
    uint64_t end = start + size;
    for (uint64_t current = start; current < end;) {
        if (result->count >= 4096) {
            gak_format_fail("PE certificate count exceeds 4096"); return 0;
        }
        if (end - current < 8) {
            gak_format_fail("truncated PE certificate entry"); return 0;
        }
        uint64_t entry_length = gak_number(bytes, current, 4, 0);
        if (entry_length < 8) {
            gak_format_fail("PE certificate entry is shorter than its header"); return 0;
        }
        uint64_t aligned = (entry_length + 7u) & ~7u;
        if (aligned > end - current) {
            gak_format_fail("PE certificate entries exceed directory size"); return 0;
        }
        if (selected >= 0 && (uint64_t)selected == result->count) {
            result->offset = current + 8;
            result->size = entry_length - 8;
            result->revision = gak_number(bytes, current + 4, 2, 0);
            result->kind = gak_number(bytes, current + 6, 2, 0);
        }
        result->count++;
        current += aligned;
    }
    return 1;
}

int64_t gak_native_formats_certificate_count(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakCertificateSelection result = {0};
    if (!gak_pe_certificate_scan(value, -1, &result)) return -1;
    return (int64_t)result.count;
}

int64_t gak_native_formats_certificate_number(const void *value, int64_t index,
                                               int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    if (index < 0) { gak_format_fail("certificate index out of range"); return -1; }
    GakCertificateSelection result = {0};
    if (!gak_pe_certificate_scan(value, index, &result)) return -1;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("certificate index out of range"); return -1;
    }
    uint64_t number = part == 0 ? result.offset : part == 1 ? result.size
                    : part == 2 ? result.revision : result.kind;
    if (number > INT64_MAX) {
        gak_format_fail(part == 0 ? "certificate offset outside i64 range"
                        : "certificate size outside i64 range"); return -1;
    }
    return (int64_t)number;
}

void *gak_native_formats_certificate_data(const void *value, int64_t index) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("certificate index out of range"); return NULL; }
    GakCertificateSelection result = {0};
    if (!gak_pe_certificate_scan(value, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("certificate index out of range"); return NULL;
    }
    return gak_format_range(value, result.offset, result.offset + result.size, 0, 0);
}

/* Dependency lookups validate the complete table, including entries after the
 * requested index, so count and name have the same malformed-input behavior. */
static int gak_dependency_map(const GakFormat *format, int pe, uint64_t address,
                              uint64_t length, uint64_t *start) {
    GakFormatRange *range = pe ? gak_pe_rva(format, address, length)
                               : gak_elf_va(format, address, length);
    if (!range) return 0;
    *start = range->start;
    format_memory -= sizeof(*range);
    free(range);
    return 1;
}

typedef struct {
    uint64_t count;
    uint64_t address;
    uint64_t kind;
    uint64_t symbol;
    int64_t addend;
    int has_addend;
    int relr;
} GakRelocationSelection;

static int gak_relocation_emit(GakRelocationSelection *result, int64_t selected,
                               uint64_t address, uint64_t kind,
                               uint64_t symbol, int64_t addend,
                               int has_addend, int relr) {
    if (result->count >= 100000) {
        gak_format_fail("ELF relocation limit exceeded"); return 0;
    }
    if (selected >= 0 && (uint64_t)selected == result->count) {
        result->address = address;
        result->kind = kind;
        result->symbol = symbol;
        result->addend = addend;
        result->has_addend = has_addend;
        result->relr = relr;
    }
    result->count++;
    return 1;
}

static int gak_pe_relocation_scan(const GakFormat *format, int64_t selected,
                                  GakRelocationSelection *result) {
    if (format->kind != 1) {
        gak_format_fail("PE relocations require a PE image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t pe_offset = gak_number(bytes, 0x3c, 4, 0);
    uint64_t optional = pe_offset + 24;
    uint64_t optional_size = gak_number(bytes, pe_offset + 20, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t directory_offset = (format->bits == 32 ? 96 : 112) + 40;
    if (optional_size < count_offset + 4) {
        gak_format_fail("PE optional header has no data-directory count"); return 0;
    }
    if (gak_number(bytes, optional + count_offset, 4, 0) < 6) return 1;
    if (optional_size < directory_offset + 8) {
        gak_format_fail("PE base relocation directory lies outside optional header"); return 0;
    }
    uint64_t directory_rva = gak_number(bytes, optional + directory_offset, 4, 0);
    uint64_t directory_size = gak_number(bytes, optional + directory_offset + 4, 4, 0);
    if (!directory_rva && !directory_size) return 1;
    if (!directory_rva || !directory_size) {
        gak_format_fail("incomplete PE base relocation directory"); return 0;
    }
    if (directory_size > 16u * 1024u * 1024u) {
        gak_format_fail("PE base relocation directory exceeds 16 MiB"); return 0;
    }
    uint64_t end = directory_rva + directory_size;
    if (end > (uint64_t)UINT32_MAX + 1u) {
        gak_format_fail("PE base relocation directory outside RVA space"); return 0;
    }
    uint64_t cursor = directory_rva, blocks = 0, slots = 0;
    while (cursor < end) {
        if (blocks == 65536) {
            gak_format_fail("PE base relocation block limit exceeded"); return 0;
        }
        if (end - cursor < 8) {
            gak_format_fail("truncated PE base relocation block header"); return 0;
        }
        uint64_t header;
        if (!gak_dependency_map(format, 1, cursor, 8, &header)) return 0;
        uint64_t page_rva = gak_number(bytes, header, 4, 0);
        uint64_t block_size = gak_number(bytes, header + 4, 4, 0);
        if (block_size < 8 || block_size % 2 || block_size > end - cursor) {
            gak_format_fail("invalid PE base relocation block size"); return 0;
        }
        uint64_t count = (block_size - 8) / 2;
        slots += count;
        if (slots > 100000) {
            gak_format_fail("PE base relocation slot limit exceeded"); return 0;
        }
        if (count) {
            uint64_t body;
            if (!gak_dependency_map(format, 1, cursor + 8, count * 2, &body)) return 0;
            for (uint64_t index = 0; index < count; index++) {
                uint64_t entry = gak_number(bytes, body + index * 2, 2, 0);
                uint64_t kind = entry >> 12;
                uint64_t address = page_rva + (entry & 0xfffu);
                if (address > UINT32_MAX) {
                    gak_format_fail("PE base relocation RVA outside address space"); return 0;
                }
                if (kind) {
                    if (!gak_relocation_emit(result, selected, address, kind,
                                             0, 0, 0, 0)) return 0;
                }
                if (kind == 4) {
                    if (index + 1 >= count) {
                        gak_format_fail("PE HIGHADJ relocation lacks its pair"); return 0;
                    }
                    index++;
                }
            }
        }
        cursor += block_size;
        blocks++;
    }
    return 1;
}

typedef struct {
    uint64_t offset;
    uint64_t size;
    uint64_t entry_size;
    int encoding; /* 0 = REL, 1 = RELA, 2 = RELR */
} GakRelocationTable;

static int gak_relocation_table_compare(const void *left, const void *right) {
    const GakRelocationTable *a = left, *b = right;
    if (a->offset != b->offset) return a->offset < b->offset ? -1 : 1;
    if (a->size != b->size) return a->size < b->size ? -1 : 1;
    if (a->entry_size != b->entry_size)
        return a->entry_size < b->entry_size ? -1 : 1;
    return a->encoding < b->encoding ? -1 : a->encoding > b->encoding;
}

static int gak_elf_add_dynamic_relocation(const GakFormat *format,
                                          GakRelocationTable *tables,
                                          size_t *count, uint64_t address,
                                          uint64_t size, uint64_t entry_size,
                                          int encoding) {
    if (!size) return 1;
    if (size > 16u * 1024u * 1024u) {
        gak_format_fail("ELF relocation table exceeds 16 MiB"); return 0;
    }
    uint64_t offset;
    if (!gak_dependency_map(format, 0, address, size, &offset)) return 0;
    tables[(*count)++] = (GakRelocationTable){offset, size, entry_size, encoding};
    return 1;
}

static int gak_elf_relocation_tables(const GakFormat *format,
                                     GakRelocationTable *tables, size_t *count) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    for (uint64_t index = 0; index < format->sections; index++) {
        uint64_t at = format->section_table + index * format->section_stride;
        uint64_t kind = gak_number(bytes, at + 4, 4, big);
        if (kind != 4 && kind != 9 && kind != 19) continue;
        uint64_t offset = gak_number(bytes, at + (width == 4 ? 16 : 24), width, big);
        uint64_t size = gak_number(bytes, at + (width == 4 ? 20 : 32), width, big);
        uint64_t entry = gak_number(bytes, at + (width == 4 ? 36 : 56), width, big);
        if (size)
            tables[(*count)++] = (GakRelocationTable){offset, size, entry,
                                                        kind == 4 ? 1 : kind == 9 ? 0 : 2};
    }
    uint64_t dynamic_offset = 0, dynamic_size = 0;
    int dynamic_seen = 0;
    for (uint64_t index = 0; index < format->program_count; index++) {
        uint64_t at = format->program_table + index * format->program_stride;
        if (gak_number(bytes, at, 4, big) != 2) continue;
        dynamic_seen = 1;
        dynamic_offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        dynamic_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        break;
    }
    if (!dynamic_seen) return 1;
    if (!dynamic_size || dynamic_size > 1024u * 1024u ||
        dynamic_size % (2u * width)) {
        gak_format_fail("invalid ELF dynamic table size"); return 0;
    }
    if (!gak_span(length, dynamic_offset, dynamic_size)) {
        gak_format_fail("ELF dynamic table outside captured Source"); return 0;
    }
    static const uint64_t tags[] = {7, 8, 9, 17, 18, 19, 23, 2, 20, 36, 35, 37};
    uint64_t values[12] = {0};
    int seen[12] = {0};
    int terminated = 0;
    for (uint64_t index = 0; index < dynamic_size / (2u * width); index++) {
        uint64_t at = dynamic_offset + index * (2u * width);
        uint64_t tag = gak_number(bytes, at, width, big);
        if (!tag) { terminated = 1; break; }
        for (size_t field = 0; field < 12; field++) {
            if (tag != tags[field]) continue;
            if (seen[field]) {
                gak_format_fail("duplicate ELF relocation dynamic tag"); return 0;
            }
            seen[field] = 1;
            values[field] = gak_number(bytes, at + width, width, big);
            break;
        }
    }
    if (!terminated) {
        gak_format_fail("ELF dynamic table has no DT_NULL terminator"); return 0;
    }
    if (seen[0] || seen[1] || seen[2]) {
        if (!seen[0] || !seen[1] || !seen[2]) {
            gak_format_fail("incomplete ELF dynamic relocation table"); return 0;
        }
        if (!gak_elf_add_dynamic_relocation(format, tables, count,
                                            values[0], values[1], values[2], 1)) return 0;
    }
    if (seen[3] || seen[4] || seen[5]) {
        if (!seen[3] || !seen[4] || !seen[5]) {
            gak_format_fail("incomplete ELF dynamic relocation table"); return 0;
        }
        if (!gak_elf_add_dynamic_relocation(format, tables, count,
                                            values[3], values[4], values[5], 0)) return 0;
    }
    if (seen[6] || seen[7] || seen[8]) {
        if (!seen[6] || !seen[7] || !seen[8]) {
            gak_format_fail("incomplete ELF PLT relocation table"); return 0;
        }
        int encoding = values[8] == 7 ? 1 : values[8] == 17 ? 0 : -1;
        if (encoding < 0) { gak_format_fail("invalid ELF DT_PLTREL type"); return 0; }
        if (!gak_elf_add_dynamic_relocation(format, tables, count,
                                            values[6], values[7],
                                            width * (encoding ? 3u : 2u), encoding)) return 0;
    }
    if (seen[9] || seen[10] || seen[11]) {
        if (!seen[9] || !seen[10] || !seen[11]) {
            gak_format_fail("incomplete ELF RELR dynamic table"); return 0;
        }
        if (!gak_elf_add_dynamic_relocation(format, tables, count,
                                            values[9], values[10], values[11], 2)) return 0;
    }
    return 1;
}

static int gak_elf_relocation_scan(const GakFormat *format, int64_t selected,
                                   GakRelocationSelection *result) {
    size_t capacity = (size_t)format->sections + 4u;
    GakRelocationTable *tables = malloc(capacity * sizeof(*tables));
    if (!tables) { gak_format_fail("native allocation failed"); return 0; }
    size_t count = 0;
    if (!gak_elf_relocation_tables(format, tables, &count)) goto failed;
    qsort(tables, count, sizeof(*tables), gak_relocation_table_compare);
    size_t unique = 0;
    for (size_t index = 0; index < count; index++) {
        GakRelocationTable table = tables[index];
        if (unique && tables[unique - 1].offset == table.offset &&
            tables[unique - 1].size == table.size &&
            tables[unique - 1].entry_size == table.entry_size &&
            tables[unique - 1].encoding == table.encoding) continue;
        tables[unique++] = table;
    }
    count = unique;
    for (size_t index = 1; index < count; index++) {
        uint64_t previous_end = tables[index - 1].offset + tables[index - 1].size;
        if (previous_end < tables[index - 1].offset) {
            gak_format_fail("ELF relocation table range overflow"); goto failed;
        }
        if (previous_end > tables[index].offset) {
            gak_format_fail("overlapping ELF relocation tables"); goto failed;
        }
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    uint64_t total_bytes = 0, total_entries = 0;
    for (size_t table_index = 0; table_index < count; table_index++) {
        GakRelocationTable table = tables[table_index];
        uint64_t expected = width * (table.encoding == 2 ? 1u :
                                     table.encoding == 1 ? 3u : 2u);
        if (table.entry_size != expected || table.size % expected) {
            gak_format_fail("invalid ELF relocation entry size"); goto failed;
        }
        uint64_t entries = table.size / expected;
        if (table.size > 16u * 1024u * 1024u - total_bytes ||
            entries > 100000u - total_entries) {
            gak_format_fail("ELF relocation limit exceeded"); goto failed;
        }
        total_bytes += table.size;
        total_entries += entries;
        if (!gak_span(length, table.offset, table.size)) {
            gak_format_fail("ELF relocation table outside captured Source"); goto failed;
        }
        if (table.encoding == 2) {
            if (format->file_type != 2 && format->file_type != 3) {
                gak_format_fail("ELF RELR requires ET_EXEC or ET_DYN"); goto failed;
            }
            uint64_t next = 0;
            int have_next = 0;
            for (uint64_t index = 0; index < table.size / width; index++) {
                uint64_t entry = gak_number(bytes, table.offset + index * width,
                                            width, big);
                if (!(entry & 1u)) {
                    if (entry % width) {
                        gak_format_fail("unaligned ELF RELR address"); goto failed;
                    }
                    if (entry > UINT64_MAX - width) {
                        gak_format_fail("ELF RELR address overflow"); goto failed;
                    }
                    next = entry + width;
                    have_next = 1;
                    if (!gak_relocation_emit(result, selected, entry, 0, 0, 0,
                                             0, 1)) goto failed;
                } else {
                    if (!have_next) {
                        gak_format_fail("ELF RELR bitmap without address"); goto failed;
                    }
                    for (unsigned bit = 1; bit < width * 8u; bit++) {
                        if (!(entry & ((uint64_t)1 << bit))) continue;
                        uint64_t delta = (uint64_t)(bit - 1u) * width;
                        if (next > UINT64_MAX - delta) {
                            gak_format_fail("ELF RELR address overflow"); goto failed;
                        }
                        uint64_t address = next + delta;
                        if (width == 4 && address > UINT32_MAX) {
                            gak_format_fail("ELF RELR address outside ELF32 space"); goto failed;
                        }
                        if (!gak_relocation_emit(result, selected, address, 0, 0,
                                                 0, 0, 1)) goto failed;
                    }
                    uint64_t delta = (uint64_t)(width * 8u - 1u) * width;
                    if (next > UINT64_MAX - delta) {
                        gak_format_fail("ELF RELR address overflow"); goto failed;
                    }
                    next += delta;
                }
            }
            continue;
        }
        for (uint64_t index = 0; index < table.size / expected; index++) {
            uint64_t at = table.offset + index * expected;
            uint64_t address = gak_number(bytes, at, width, big);
            uint64_t info = gak_number(bytes, at + width, width, big);
            uint64_t kind = width == 4 ? info & 0xffu : (uint32_t)info;
            uint64_t symbol = width == 4 ? info >> 8 : info >> 32;
            int64_t addend = 0;
            if (table.encoding == 1) {
                uint64_t raw = gak_number(bytes, at + 2u * width, width, big);
                addend = width == 4 ? (int64_t)(int32_t)(uint32_t)raw : (int64_t)raw;
            }
            if (kind && !gak_relocation_emit(result, selected, address, kind,
                                             symbol, addend, table.encoding == 1,
                                             0)) goto failed;
        }
    }
    free(tables);
    return 1;
failed:
    free(tables);
    return 0;
}

static int gak_relocation_scan(const GakFormat *format, int64_t selected,
                                GakRelocationSelection *result) {
    return format->kind == 1
        ? gak_pe_relocation_scan(format, selected, result)
        : gak_elf_relocation_scan(format, selected, result);
}

const void *gak_native_formats_relocation_location(const void *value) {
    const GakFormat *format = value;
    if (!format) { gak_format_fail("invalid Format"); return NULL; }
    if (format->kind == 1) return &text_rva;
    if (format->file_type == 1) return &text_section_offset;
    if (format->file_type == 2 || format->file_type == 3) return &text_va;
    return &text_unknown;
}

int64_t gak_native_formats_relocation_count(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakRelocationSelection result = {0};
    if (!gak_relocation_scan(value, -1, &result)) return -1;
    return (int64_t)result.count;
}

int64_t gak_native_formats_relocation_number(const void *value, int64_t index,
                                              int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    if (index < 0) { gak_format_fail("relocation index out of range"); return -1; }
    GakRelocationSelection result = {0};
    if (!gak_relocation_scan(value, index, &result)) return -1;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("relocation index out of range"); return -1;
    }
    const GakFormat *format = value;
    if (part == 0 && format->kind != 1) {
        gak_format_fail("relocation_rva requires a PE image"); return -1;
    }
    if ((part == 1 || part == 2) && result.relr) {
        gak_format_fail(part == 1 ? "RELR relocation has no raw type code"
                                  : "RELR relocation has no symbol index"); return -1;
    }
    if (part == 2 && format->kind == 1) {
        gak_format_fail("ELF relocation expected"); return -1;
    }
    if (part == 3 && !result.has_addend) {
        gak_format_fail("relocation has no explicit addend"); return -1;
    }
    return part == 0 ? (int64_t)result.address
         : part == 1 ? (int64_t)result.kind
         : part == 2 ? (int64_t)result.symbol : result.addend;
}

uint64_t gak_native_formats_relocation_address_u64(const void *value, int64_t index) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    if (index < 0) { gak_format_fail("relocation index out of range"); return 0; }
    GakRelocationSelection result = {0};
    if (!gak_relocation_scan(value, index, &result)) return 0;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("relocation index out of range"); return 0;
    }
    return result.address;
}

static const char *gak_elf_relocation_label(uint16_t machine, uint64_t kind) {
    static const struct { uint16_t machine; uint32_t kind; const char *name; } labels[] = {
        {3, 1, "R_386_32"}, {3, 2, "R_386_PC32"}, {3, 3, "R_386_GOT32"},
        {3, 4, "R_386_PLT32"}, {3, 5, "R_386_COPY"},
        {3, 6, "R_386_GLOB_DAT"}, {3, 7, "R_386_JMP_SLOT"},
        {3, 8, "R_386_RELATIVE"}, {3, 9, "R_386_GOTOFF"},
        {3, 10, "R_386_GOTPC"}, {3, 11, "R_386_32PLT"},
        {3, 42, "R_386_IRELATIVE"},
        {62, 1, "R_X86_64_64"}, {62, 2, "R_X86_64_PC32"},
        {62, 3, "R_X86_64_GOT32"}, {62, 4, "R_X86_64_PLT32"},
        {62, 5, "R_X86_64_COPY"}, {62, 6, "R_X86_64_GLOB_DAT"},
        {62, 7, "R_X86_64_JUMP_SLOT"}, {62, 8, "R_X86_64_RELATIVE"},
        {62, 9, "R_X86_64_GOTPCREL"}, {62, 10, "R_X86_64_32"},
        {62, 11, "R_X86_64_32S"}, {62, 37, "R_X86_64_IRELATIVE"},
        {40, 2, "R_ARM_ABS32"}, {40, 3, "R_ARM_REL32"},
        {40, 20, "R_ARM_COPY"}, {40, 21, "R_ARM_GLOB_DAT"},
        {40, 22, "R_ARM_JUMP_SLOT"}, {40, 23, "R_ARM_RELATIVE"},
        {40, 28, "R_ARM_CALL"}, {40, 29, "R_ARM_JUMP24"},
        {40, 160, "R_ARM_IRELATIVE"},
        {183, 257, "R_AARCH64_ABS64"}, {183, 258, "R_AARCH64_ABS32"},
        {183, 260, "R_AARCH64_PREL64"}, {183, 261, "R_AARCH64_PREL32"},
        {183, 282, "R_AARCH64_JUMP26"}, {183, 283, "R_AARCH64_CALL26"},
        {183, 1024, "R_AARCH64_COPY"}, {183, 1025, "R_AARCH64_GLOB_DAT"},
        {183, 1026, "R_AARCH64_JUMP_SLOT"}, {183, 1027, "R_AARCH64_RELATIVE"},
        {183, 1032, "R_AARCH64_IRELATIVE"},
        {243, 1, "R_RISCV_32"}, {243, 2, "R_RISCV_64"},
        {243, 3, "R_RISCV_RELATIVE"}, {243, 4, "R_RISCV_COPY"},
        {243, 5, "R_RISCV_JUMP_SLOT"}, {243, 17, "R_RISCV_JAL"},
        {243, 18, "R_RISCV_CALL"}, {243, 19, "R_RISCV_CALL_PLT"},
        {243, 58, "R_RISCV_IRELATIVE"}
    };
    for (size_t index = 0; index < sizeof(labels) / sizeof(labels[0]); index++)
        if (labels[index].machine == machine && labels[index].kind == kind)
            return labels[index].name;
    return "unknown";
}

void *gak_native_formats_relocation_text(const void *value, int64_t index,
                                          int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("relocation index out of range"); return NULL; }
    GakRelocationSelection result = {0};
    if (!gak_relocation_scan(value, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("relocation index out of range"); return NULL;
    }
    const GakFormat *format = value;
    const char *label = "unknown";
    if (result.relr) label = "RELR_RELATIVE";
    else if (format->kind == 1)
        label = result.kind == 1 ? "HIGH" : result.kind == 2 ? "LOW"
              : result.kind == 3 ? "HIGHLOW" : result.kind == 4 ? "HIGHADJ"
              : result.kind == 10 ? "DIR64" : "unknown";
    else label = gak_elf_relocation_label(format->machine, result.kind);
    const char *location = format->file_type == 1 ? "section_offset"
                           : format->file_type == 2 || format->file_type == 3
                           ? "va" : "unknown";
    char text[96];
    int size = part == 0
        ? snprintf(text, sizeof(text), "0x%llx", (unsigned long long)result.address)
        : part == 1
        ? snprintf(text, sizeof(text), "%s", label)
        : format->kind == 1
        ? snprintf(text, sizeof(text), "%s @ 0x%llx", label,
                   (unsigned long long)result.address)
        : snprintf(text, sizeof(text), "%s @ %s 0x%llx", label, location,
                   (unsigned long long)result.address);
    if (size < 0 || (size_t)size >= sizeof(text)) {
        gak_format_fail("invalid relocation text"); return NULL;
    }
    return gak_format_box(text, (size_t)size);
}

static void *gak_dependency_text(const uint8_t *raw, size_t length) {
    if (length > 4096 || length > (SIZE_MAX - 8) / 4) {
        gak_format_fail("dependency name exceeds native limit"); return NULL;
    }
    size_t escaped = 0;
    for (size_t index = 0; index < length; index++)
        escaped += raw[index] >= 0x20 && raw[index] <= 0x7e ? 1u : 4u;
    if (escaped > 64u * 1024u * 1024u - 8u ||
        format_memory > 64u * 1024u * 1024u - 8u - escaped) {
        gak_format_fail("format memory limit"); return NULL;
    }
    uint8_t *box = malloc(escaped + 8);
    if (!box) { gak_format_fail("native allocation failed"); return NULL; }
    uint64_t wide = (uint64_t)escaped;
    memcpy(box, &wide, 8);
    static const char digits[] = "0123456789abcdef";
    size_t cursor = 8;
    for (size_t index = 0; index < length; index++) {
        uint8_t byte = raw[index];
        if (byte >= 0x20 && byte <= 0x7e) box[cursor++] = byte;
        else {
            box[cursor++] = '\\'; box[cursor++] = 'x';
            box[cursor++] = digits[byte >> 4]; box[cursor++] = digits[byte & 15];
        }
    }
    format_memory += escaped + 8;
    return box;
}

static int gak_clr_utf8_valid(const uint8_t *bytes, uint64_t length);

typedef struct {
    uint64_t count;
    const uint8_t *name;
    size_t name_length;
    uint64_t value;
    int64_t section;
    uint64_t symbol_type;
    uint64_t storage;
    uint64_t aux_count;
} GakCoffSymbolSelection;

static int gak_pe_coff_symbol_scan(const GakFormat *format, int64_t selected,
                                   GakCoffSymbolSelection *result) {
    gak_formats_error = NULL;
    if (!format || format->kind != 1) {
        gak_format_fail("PE COFF symbols require a PE image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    uint64_t coff = format->machine_at;
    uint64_t table = gak_number(bytes, coff + 8u, 4, 0);
    uint64_t rows = gak_number(bytes, coff + 12u, 4, 0);
    if (!table && !rows) {
        if (selected >= 0) {
            gak_format_fail("PE COFF symbol index out of range"); return 0;
        }
        return 1;
    }
    if (!table || !rows || rows > 100000u) {
        gak_format_fail("invalid PE COFF symbol table location or count"); return 0;
    }
    uint64_t table_size = rows * 18u;
    if (!gak_span(length, table, table_size)) {
        gak_format_fail("PE COFF symbol table outside captured Source"); return 0;
    }
    uint64_t strings = table + table_size;
    if (!gak_span(length, strings, 4)) {
        gak_format_fail("PE COFF string table header outside captured Source"); return 0;
    }
    uint64_t string_size = gak_number(bytes, strings, 4, 0);
    if (string_size < 4 || string_size > 16u * 1024u * 1024u ||
        !gak_span(length, strings, string_size)) {
        gak_format_fail("invalid PE COFF string table size"); return 0;
    }
    for (uint64_t row = 0; row < rows;) {
        uint64_t at = table + row * 18u;
        uint64_t aux = bytes[at + 17u];
        if (aux >= rows - row) {
            gak_format_fail("PE COFF auxiliary symbol exceeds table"); return 0;
        }
        if (selected >= 0 && (uint64_t)selected == result->count) {
            const uint8_t *name = bytes + at;
            uint64_t name_length = 0;
            if (gak_number(bytes, at, 4, 0) == 0) {
                uint64_t offset = gak_number(bytes, at + 4u, 4, 0);
                if (offset < 4 || offset >= string_size) {
                    gak_format_fail("PE COFF name offset outside string table"); return 0;
                }
                name = bytes + strings + offset;
                uint64_t available = string_size - offset;
                uint64_t limit = available < 4097u ? available : 4097u;
                while (name_length < limit && name[name_length]) name_length++;
                if (name_length == limit) {
                    gak_format_fail(available > 4097u
                        ? "PE COFF symbol name exceeds 4096 bytes"
                        : "unterminated PE COFF symbol name"); return 0;
                }
            } else {
                while (name_length < 8 && name[name_length]) name_length++;
            }
            if (name_length > 4096) {
                gak_format_fail("PE COFF symbol name exceeds 4096 bytes"); return 0;
            }
            if (!gak_clr_utf8_valid(name, name_length)) {
                gak_format_fail("invalid PE COFF symbol name UTF-8"); return 0;
            }
            result->name = name;
            result->name_length = (size_t)name_length;
            result->value = gak_number(bytes, at + 8u, 4, 0);
            uint64_t raw_section = gak_number(bytes, at + 12u, 2, 0);
            result->section = raw_section <= 0x7fffu
                ? (int64_t)raw_section : (int64_t)raw_section - 0x10000;
            result->symbol_type = gak_number(bytes, at + 14u, 2, 0);
            result->storage = bytes[at + 16u];
            result->aux_count = aux;
        }
        result->count++;
        row += aux + 1u;
    }
    if (selected >= 0 && (uint64_t)selected >= result->count) {
        gak_format_fail("PE COFF symbol index out of range"); return 0;
    }
    return 1;
}

int64_t gak_native_formats_coff_symbol_count(const void *value) {
    GakCoffSymbolSelection result = {0};
    if (!gak_pe_coff_symbol_scan(value, -1, &result)) return -1;
    return (int64_t)result.count;
}

void *gak_native_formats_coff_symbol_name(const void *value, int64_t index) {
    GakCoffSymbolSelection result = {0};
    if (index < 0) {
        gak_format_fail("PE COFF symbol index out of range"); return NULL;
    }
    if (!gak_pe_coff_symbol_scan(value, index, &result)) return NULL;
    return gak_format_box((const char *)result.name, result.name_length);
}

int64_t gak_native_formats_coff_symbol_field(const void *value, int64_t index,
                                              const void *field) {
    gak_formats_error = NULL;
    int part;
    if (gak_format_name(field, "value")) part = 0;
    else if (gak_format_name(field, "section")) part = 1;
    else if (gak_format_name(field, "type")) part = 2;
    else if (gak_format_name(field, "storage")) part = 3;
    else if (gak_format_name(field, "aux_count")) part = 4;
    else { gak_format_fail("unknown PE COFF symbol field"); return -1; }
    if (index < 0) {
        gak_format_fail("PE COFF symbol index out of range"); return -1;
    }
    GakCoffSymbolSelection result = {0};
    if (!gak_pe_coff_symbol_scan(value, index, &result)) return -1;
    switch (part) {
        case 0: return (int64_t)result.value;
        case 1: return result.section;
        case 2: return (int64_t)result.symbol_type;
        case 3: return (int64_t)result.storage;
        default: return (int64_t)result.aux_count;
    }
}

static void gak_dependency_text_free(void *box) {
    uint64_t length;
    memcpy(&length, box, 8);
    format_memory -= (size_t)length + 8;
    free(box);
}

typedef struct {
    uint64_t count;
    uint64_t offset;
    uint64_t size;
    uint64_t timestamp;
    uint64_t kind;
    uint64_t age;
    const uint8_t *guid;
    const uint8_t *path;
    size_t path_length;
    int has_pdb;
} GakDebugSelection;

static int gak_pe_debug_scan(const GakFormat *format, int64_t selected,
                             GakDebugSelection *result) {
    if (format->kind != 1) {
        gak_format_fail("PE debug entries require a PE image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    uint64_t pe_offset = gak_number(bytes, 0x3c, 4, 0);
    uint64_t optional = pe_offset + 24;
    uint64_t optional_size = gak_number(bytes, pe_offset + 20, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t directory_offset = (format->bits == 32 ? 96 : 112) + 48;
    if (optional_size < count_offset + 4) {
        gak_format_fail("PE optional header has no data-directory count"); return 0;
    }
    if (gak_number(bytes, optional + count_offset, 4, 0) < 7) return 1;
    if (optional_size < directory_offset + 8) {
        gak_format_fail("PE debug directory lies outside optional header"); return 0;
    }
    uint64_t directory_rva = gak_number(bytes, optional + directory_offset, 4, 0);
    uint64_t directory_size = gak_number(bytes, optional + directory_offset + 4, 4, 0);
    if (!directory_rva && !directory_size) return 1;
    if (!directory_rva || !directory_size) {
        gak_format_fail("incomplete PE debug directory"); return 0;
    }
    if (directory_size > 16u * 1024u * 1024u) {
        gak_format_fail("PE debug directory exceeds 16 MiB"); return 0;
    }
    if (directory_size % 28u) {
        gak_format_fail("PE debug directory has a partial entry"); return 0;
    }
    if (directory_size / 28u > 4096u) {
        gak_format_fail("PE debug directory exceeds 4096 entries"); return 0;
    }
    uint64_t start;
    if (!gak_dependency_map(format, 1, directory_rva, directory_size, &start)) return 0;
    for (uint64_t index = 0; index < directory_size / 28u; index++) {
        uint64_t at = start + index * 28u;
        uint64_t timestamp = gak_number(bytes, at + 4u, 4, 0);
        uint64_t kind = gak_number(bytes, at + 12u, 4, 0);
        uint64_t size = gak_number(bytes, at + 16u, 4, 0);
        uint64_t data_rva = gak_number(bytes, at + 20u, 4, 0);
        uint64_t pointer = gak_number(bytes, at + 24u, 4, 0);
        if (size > 16u * 1024u * 1024u) {
            gak_format_fail("PE debug data exceeds 16 MiB"); return 0;
        }
        uint64_t offset = 0;
        if (size && pointer) {
            if (!gak_span(length, pointer, size)) {
                gak_format_fail("PE debug data outside captured Source"); return 0;
            }
            offset = pointer;
        } else if (size && data_rva) {
            if (!gak_dependency_map(format, 1, data_rva, size, &offset)) return 0;
        } else if (size) {
            gak_format_fail("PE debug entry has no data address"); return 0;
        }
        const uint8_t *guid = NULL;
        const uint8_t *path = NULL;
        size_t path_length = 0;
        uint64_t age = 0;
        int has_pdb = 0;
        if (kind == 2 && size >= 4 && memcmp(bytes + offset, "RSDS", 4) == 0) {
            if (size < 25) {
                gak_format_fail("truncated PE CodeView RSDS data"); return 0;
            }
            guid = bytes + offset + 4;
            age = gak_number(bytes, offset + 20, 4, 0);
            path = bytes + offset + 24;
            uint64_t available = size - 24;
            uint64_t scan = available < 4097u ? available : 4097u;
            while (path_length < scan && path[path_length]) path_length++;
            if (path_length == scan) {
                gak_format_fail(available > 4096u ? "PE PDB path exceeds 4096 bytes"
                                               : "unterminated PE PDB path"); return 0;
            }
            if (!path_length) {
                gak_format_fail("empty PE PDB path"); return 0;
            }
            if (path_length > 4096u) {
                gak_format_fail("PE PDB path exceeds 4096 bytes"); return 0;
            }
            has_pdb = 1;
        }
        if (selected >= 0 && (uint64_t)selected == index) {
            result->offset = offset;
            result->size = size;
            result->timestamp = timestamp;
            result->kind = kind;
            result->age = age;
            result->guid = guid;
            result->path = path;
            result->path_length = path_length;
            result->has_pdb = has_pdb;
        }
        result->count++;
    }
    return 1;
}

int64_t gak_native_formats_debug_count(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakDebugSelection result = {0};
    if (!gak_pe_debug_scan(value, -1, &result)) return -1;
    return (int64_t)result.count;
}

int64_t gak_native_formats_debug_number(const void *value, int64_t index, int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    if (index < 0) { gak_format_fail("debug index out of range"); return -1; }
    GakDebugSelection result = {0};
    if (!gak_pe_debug_scan(value, index, &result)) return -1;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("debug index out of range"); return -1;
    }
    if (part == 3 && !result.has_pdb) {
        gak_format_fail("PE debug entry has no RSDS PDB data"); return -1;
    }
    uint64_t number = part == 0 ? result.kind : part == 1 ? result.timestamp
                    : part == 2 ? result.size : result.age;
    return (int64_t)number;
}

void *gak_native_formats_debug_text(const void *value, int64_t index, int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("debug index out of range"); return NULL; }
    GakDebugSelection result = {0};
    if (!gak_pe_debug_scan(value, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("debug index out of range"); return NULL;
    }
    if (part == 0) {
        const char *label = result.kind == 0 ? "unknown" : result.kind == 1 ? "coff"
                          : result.kind == 2 ? "codeview" : result.kind == 16 ? "repro" : "other";
        return gak_format_box(label, strlen(label));
    }
    if (!result.has_pdb) {
        gak_format_fail("PE debug entry has no RSDS PDB data"); return NULL;
    }
    if (part == 1) return gak_dependency_text(result.path, result.path_length);
    const uint8_t *guid = result.guid;
    char text[37];
    int size = snprintf(text, sizeof(text),
                        "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                        (unsigned)gak_number(guid, 0, 4, 0),
                        (unsigned)gak_number(guid, 4, 2, 0),
                        (unsigned)gak_number(guid, 6, 2, 0),
                        guid[8], guid[9], guid[10], guid[11],
                        guid[12], guid[13], guid[14], guid[15]);
    if (size != 36) { gak_format_fail("invalid PE PDB GUID"); return NULL; }
    return gak_format_box(text, 36);
}

void *gak_native_formats_debug_data(const void *value, int64_t index) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("debug index out of range"); return NULL; }
    GakDebugSelection result = {0};
    if (!gak_pe_debug_scan(value, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("debug index out of range"); return NULL;
    }
    if (!result.size) { gak_format_fail("PE debug entry has no data"); return NULL; }
    return gak_format_range(value, result.offset, result.offset + result.size, 0, 0);
}

static int gak_pe_text(const GakFormat *format, uint64_t rva, uint64_t max_length,
                       const uint8_t **name, size_t *name_length) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    uint64_t text_at;
    if (!gak_dependency_map(format, 1, rva, 1, &text_at)) return 0;
    uint64_t available = 0;
    if (format->headers_available && rva < format->headers_size) {
        available = format->headers_size - rva;
    } else {
        for (uint64_t section = 0; section < format->sections; section++) {
            uint64_t header = format->section_table + section * 40u;
            uint64_t start = gak_number(bytes, header + 12, 4, 0);
            uint64_t size = gak_number(bytes, header + 16, 4, 0);
            if (rva >= start && rva - start < size) {
                available = size - (rva - start);
                break;
            }
        }
    }
    if (!available) { gak_format_fail("PE text has no file-backed bytes"); return 0; }
    if (available > max_length) available = max_length;
    if (available > length - text_at) available = length - text_at;
    uint64_t text_size = 0;
    while (text_size < available && bytes[text_at + text_size]) text_size++;
    if (text_size == available) { gak_format_fail("unterminated PE text"); return 0; }
    if (!text_size) { gak_format_fail("empty PE text"); return 0; }
    *name = bytes + text_at;
    *name_length = (size_t)text_size;
    return 1;
}

static int gak_pe_dependencies(const GakFormat *format, int64_t selected,
                                uint64_t *count, const uint8_t **name,
                                size_t *name_length) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t pe_offset = gak_number(bytes, 0x3c, 4, 0);
    uint64_t optional = pe_offset + 24;
    uint64_t optional_size = gak_number(bytes, pe_offset + 20, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t import_offset = format->bits == 32 ? 104 : 120;
    if (optional_size < count_offset + 4) {
        gak_format_fail("PE optional header has no data-directory count"); return 0;
    }
    if (gak_number(bytes, optional + count_offset, 4, 0) < 2) {
        *count = 0; return 1;
    }
    if (optional_size < import_offset + 8) {
        gak_format_fail("PE import directory lies outside optional header"); return 0;
    }
    uint64_t directory_rva = gak_number(bytes, optional + import_offset, 4, 0);
    uint64_t directory_size = gak_number(bytes, optional + import_offset + 4, 4, 0);
    if (!directory_rva && !directory_size) { *count = 0; return 1; }
    if (!directory_rva || !directory_size) {
        gak_format_fail("incomplete PE import directory"); return 0;
    }
    for (uint64_t index = 0; index <= 4096; index++) {
        uint64_t relative = index * 20u;
        if (relative + 20u > directory_size) {
            gak_format_fail("PE import directory has no null descriptor"); return 0;
        }
        uint64_t at;
        if (!gak_dependency_map(format, 1, directory_rva + relative, 20, &at)) return 0;
        int empty = 1;
        for (size_t byte = 0; byte < 20; byte++) empty &= bytes[at + byte] == 0;
        if (empty) { *count = index; return 1; }
        if (index == 4096) {
            gak_format_fail("PE import directory exceeds 4096 descriptors"); return 0;
        }
        uint64_t lookup_rva = gak_number(bytes, at, 4, 0);
        uint64_t library_rva = gak_number(bytes, at + 12, 4, 0);
        uint64_t iat_rva = gak_number(bytes, at + 16, 4, 0);
        if (!library_rva || (!lookup_rva && !iat_rva)) {
            gak_format_fail("PE import descriptor lacks a library or lookup table"); return 0;
        }
        const uint8_t *text;
        size_t text_size;
        if (!gak_pe_text(format, library_rva, 1024, &text, &text_size)) return 0;
        if (selected >= 0 && (uint64_t)selected == index) {
            *name = text;
            *name_length = text_size;
        }
    }
    gak_format_fail("PE import directory exceeds 4096 descriptors");
    return 0;
}

typedef struct {
    uint64_t count;
    const uint8_t *library;
    size_t library_length;
    const uint8_t *symbol;
    size_t symbol_length;
    uint16_t ordinal;
    int is_ordinal;
    uint64_t iat_rva;
} GakImportSelection;

static int gak_pe_import_directory(const GakFormat *format, int delayed,
                                    uint64_t *rva, uint64_t *size) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t pe_offset = gak_number(bytes, 0x3c, 4, 0);
    uint64_t optional = pe_offset + 24;
    uint64_t optional_size = gak_number(bytes, pe_offset + 20, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t directory_offset = delayed
        ? (format->bits == 32 ? 200 : 216)
        : (format->bits == 32 ? 104 : 120);
    if (optional_size < count_offset + 4) {
        gak_format_fail("PE optional header has no data-directory count"); return 0;
    }
    if (gak_number(bytes, optional + count_offset, 4, 0) < (delayed ? 14u : 2u)) {
        *rva = 0; *size = 0; return 1;
    }
    if (optional_size < directory_offset + 8) {
        gak_format_fail(delayed ? "PE delay import directory lies outside optional header"
                                : "PE import directory lies outside optional header");
        return 0;
    }
    *rva = gak_number(bytes, optional + directory_offset, 4, 0);
    *size = gak_number(bytes, optional + directory_offset + 4, 4, 0);
    if (!!*rva != !!*size) {
        gak_format_fail(delayed ? "incomplete PE delay import directory"
                                : "incomplete PE import directory");
        return 0;
    }
    return 1;
}

static int gak_pe_delay_rva(const GakFormat *format, uint64_t address,
                            int va_based, uint64_t *rva) {
    if (!va_based) { *rva = address; return 1; }
    if (!format->image_base_width) {
        gak_format_fail("PE image base is unavailable"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t image_base = gak_number(bytes, format->image_base_at,
                                     (unsigned)format->image_base_width, 0);
    if (address < image_base) {
        gak_format_fail("PE delay import VA is below image base"); return 0;
    }
    *rva = address - image_base;
    return 1;
}

static int gak_pe_delay_dependencies(const GakFormat *format, int64_t selected,
                                      uint64_t *count, const uint8_t **name,
                                      size_t *name_length) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t directory_rva, directory_size;
    if (!gak_pe_import_directory(format, 1, &directory_rva, &directory_size)) return 0;
    if (!directory_rva) { *count = 0; return 1; }
    for (uint64_t index = 0; index <= 4096; index++) {
        uint64_t relative = index * 32u;
        if (relative + 32u > directory_size) {
            gak_format_fail("PE delay import directory has no null descriptor"); return 0;
        }
        uint64_t at;
        if (!gak_dependency_map(format, 1, directory_rva + relative, 32, &at)) return 0;
        int empty = 1;
        for (size_t byte = 0; byte < 32; byte++) empty &= bytes[at + byte] == 0;
        if (empty) { *count = index; return 1; }
        if (index == 4096) {
            gak_format_fail("PE delay import directory exceeds 4096 descriptors"); return 0;
        }
        uint64_t attributes = gak_number(bytes, at, 4, 0);
        if (attributes & ~1u) {
            gak_format_fail("PE delay import descriptor has reserved attribute bits");
            return 0;
        }
        uint64_t library_address = gak_number(bytes, at + 4, 4, 0);
        uint64_t iat_address = gak_number(bytes, at + 12, 4, 0);
        uint64_t lookup_address = gak_number(bytes, at + 16, 4, 0);
        if (!library_address || !lookup_address) {
            gak_format_fail("PE delay import descriptor lacks a library or name table");
            return 0;
        }
        uint64_t library_rva, lookup_rva;
        int va_based = attributes == 0;
        if (!gak_pe_delay_rva(format, library_address, va_based, &library_rva) ||
            !gak_pe_delay_rva(format, lookup_address, va_based, &lookup_rva)) return 0;
        uint64_t ignored_iat;
        if (iat_address && !gak_pe_delay_rva(format, iat_address, va_based, &ignored_iat))
            return 0;
        (void)lookup_rva;
        const uint8_t *text;
        size_t text_size;
        if (!gak_pe_text(format, library_rva, 1024, &text, &text_size)) return 0;
        if (selected >= 0 && (uint64_t)selected == index) {
            *name = text;
            *name_length = text_size;
        }
    }
    gak_format_fail("PE delay import directory exceeds 4096 descriptors");
    return 0;
}

static int gak_pe_import_scan(const GakFormat *format, int delayed,
                              int64_t selected, GakImportSelection *result) {
    if (format->kind != 1) {
        gak_format_fail(delayed ? "PE delay imports require a PE image"
                                : "PE imports require a PE image");
        return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t directory_rva, directory_size;
    if (!gak_pe_import_directory(format, delayed, &directory_rva, &directory_size)) return 0;
    if (!directory_rva) return 1;
    uint64_t descriptor_count = 0;
    const uint8_t *unused_name = NULL;
    size_t unused_length = 0;
    if (!(delayed
              ? gak_pe_delay_dependencies(format, -1, &descriptor_count,
                                           &unused_name, &unused_length)
              : gak_pe_dependencies(format, -1, &descriptor_count,
                                    &unused_name, &unused_length))) return 0;
    (void)descriptor_count;
    uint64_t descriptor_size = delayed ? 32 : 20;
    unsigned thunk_width = format->bits == 32 ? 4 : 8;
    uint64_t ordinal_flag = (uint64_t)1 << (thunk_width * 8 - 1);
    for (uint64_t descriptor = 0; descriptor <= 4096; descriptor++) {
        uint64_t relative = descriptor * descriptor_size;
        if (relative + descriptor_size > directory_size) {
            gak_format_fail(delayed ? "PE delay import directory has no null descriptor"
                                    : "PE import directory has no null descriptor");
            return 0;
        }
        uint64_t at;
        if (!gak_dependency_map(format, 1, directory_rva + relative,
                                descriptor_size, &at)) return 0;
        int empty = 1;
        for (uint64_t byte = 0; byte < descriptor_size; byte++)
            empty &= bytes[at + byte] == 0;
        if (empty) return 1;
        if (descriptor == 4096) {
            gak_format_fail(delayed ? "PE delay import directory exceeds 4096 descriptors"
                                    : "PE import directory exceeds 4096 descriptors");
            return 0;
        }
        uint64_t lookup_rva, library_rva, iat_rva;
        int va_based = 0;
        if (delayed) {
            uint64_t attributes = gak_number(bytes, at, 4, 0);
            if (attributes & ~1u) {
                gak_format_fail("PE delay import descriptor has reserved attribute bits");
                return 0;
            }
            uint64_t library_address = gak_number(bytes, at + 4, 4, 0);
            uint64_t iat_address = gak_number(bytes, at + 12, 4, 0);
            uint64_t lookup_address = gak_number(bytes, at + 16, 4, 0);
            if (!library_address || !lookup_address) {
                gak_format_fail("PE delay import descriptor lacks a library or name table");
                return 0;
            }
            va_based = attributes == 0;
            if (!gak_pe_delay_rva(format, library_address, va_based, &library_rva) ||
                !gak_pe_delay_rva(format, lookup_address, va_based, &lookup_rva)) return 0;
            iat_rva = 0;
            if (iat_address && !gak_pe_delay_rva(format, iat_address, va_based, &iat_rva))
                return 0;
        } else {
            lookup_rva = gak_number(bytes, at, 4, 0);
            library_rva = gak_number(bytes, at + 12, 4, 0);
            iat_rva = gak_number(bytes, at + 16, 4, 0);
            if (!library_rva || (!lookup_rva && !iat_rva)) {
                gak_format_fail("PE import descriptor lacks a library or lookup table");
                return 0;
            }
            if (!lookup_rva) lookup_rva = iat_rva;
        }
        const uint8_t *library;
        size_t library_length;
        if (!gak_pe_text(format, library_rva, 1024, &library, &library_length)) return 0;
        for (uint64_t symbol_index = 0; symbol_index <= 10000; symbol_index++) {
            uint64_t delta = symbol_index * thunk_width;
            if (lookup_rva > UINT64_MAX - delta) {
                gak_format_fail("PE import lookup RVA overflow"); return 0;
            }
            uint64_t thunk_at;
            if (!gak_dependency_map(format, 1, lookup_rva + delta,
                                    thunk_width, &thunk_at)) return 0;
            uint64_t raw = gak_number(bytes, thunk_at, thunk_width, 0);
            if (!raw) break;
            if (result->count >= 10000) {
                gak_format_fail("PE imports exceed 10000 symbols"); return 0;
            }
            if (iat_rva && (iat_rva > UINT32_MAX || delta > UINT32_MAX - iat_rva)) {
                gak_format_fail("PE import address table RVA outside PE address space");
                return 0;
            }
            const uint8_t *symbol = NULL;
            size_t symbol_length = 0;
            uint16_t ordinal = 0;
            int is_ordinal = raw & ordinal_flag ? 1 : 0;
            if (is_ordinal) {
                if (raw & ~(ordinal_flag | 0xffffu)) {
                    gak_format_fail("PE import ordinal has reserved bits set"); return 0;
                }
                ordinal = (uint16_t)(raw & 0xffffu);
            } else {
                uint64_t name_rva;
                if (!gak_pe_delay_rva(format, raw, va_based, &name_rva)) return 0;
                if (name_rva > UINT32_MAX) {
                    gak_format_fail("PE import name RVA outside PE address space"); return 0;
                }
                uint64_t hint_at;
                if (!gak_dependency_map(format, 1, name_rva, 2, &hint_at)) return 0;
                if (!gak_pe_text(format, name_rva + 2, 4096,
                                 &symbol, &symbol_length)) return 0;
            }
            if (selected >= 0 && (uint64_t)selected == result->count) {
                result->library = library;
                result->library_length = library_length;
                result->symbol = symbol;
                result->symbol_length = symbol_length;
                result->ordinal = ordinal;
                result->is_ordinal = is_ordinal;
                result->iat_rva = iat_rva ? iat_rva + delta : 0;
            }
            result->count++;
            if (symbol_index == 10000) {
                gak_format_fail("PE import lookup table has no null entry"); return 0;
            }
        }
    }
    gak_format_fail(delayed ? "PE delay import directory exceeds 4096 descriptors"
                            : "PE import directory exceeds 4096 descriptors");
    return 0;
}

int64_t gak_native_formats_import_count(const void *value, int delayed) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakImportSelection result = {0};
    if (!gak_pe_import_scan(value, delayed, -1, &result)) return -1;
    return (int64_t)result.count;
}

#ifdef GALEIKAN_FORMATS_IMPORT_FINGERPRINT
static void *gak_native_formats_fingerprint(const void *value, int dependency) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    const GakFormat *format = value;
    if (!dependency && format->kind != 1) {
        gak_format_fail("PE imports require a PE image"); return NULL;
    }
    const GakSourceHead *source = format->source;
    if (!source || !source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return NULL;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, sizeof backing_size);
    if (source->end > backing_size) {
        gak_format_fail("invalid Source"); return NULL;
    }
    const uint8_t *bytes = source->backing + sizeof backing_size + source->start;
    char fingerprint[64];
    uint8_t error[256] = {0};
    int32_t status = dependency
        ? galeikan_formats_dependency_fingerprint(bytes, (size_t)(source->end - source->start),
                                                 (uint8_t *)fingerprint, error, sizeof error)
        : galeikan_formats_import_fingerprint(bytes, (size_t)(source->end - source->start),
                                             (uint8_t *)fingerprint, error, sizeof error);
    if (status) {
        gak_format_fail(error[0] ? (const char *)error : "fingerprint failed");
        return NULL;
    }
    return gak_format_box(fingerprint, sizeof fingerprint);
}
void *gak_native_formats_import_fingerprint(const void *value) {
    return gak_native_formats_fingerprint(value, 0);
}
void *gak_native_formats_dependency_fingerprint(const void *value) {
    return gak_native_formats_fingerprint(value, 1);
}
#endif

int64_t gak_native_formats_import_iat_rva(const void *value, int64_t index,
                                           int delayed) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    if (index < 0) { gak_format_fail("import index out of range"); return -1; }
    GakImportSelection result = {0};
    if (!gak_pe_import_scan(value, delayed, index, &result)) return -1;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("import index out of range"); return -1;
    }
    if (!result.iat_rva) {
        gak_format_fail("import has no address table"); return -1;
    }
    return (int64_t)result.iat_rva;
}

void *gak_native_formats_import_text(const void *value, int64_t index,
                                      int delayed, int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("import index out of range"); return NULL; }
    GakImportSelection result = {0};
    if (!gak_pe_import_scan(value, delayed, index, &result)) return NULL;
    if ((uint64_t)index >= result.count || !result.library) {
        gak_format_fail("import index out of range"); return NULL;
    }
    if (part == 0) return gak_dependency_text(result.library, result.library_length);
    if (part == 2) return (void *)(result.is_ordinal ? &text_ordinal : &text_name);
    char ordinal[8];
    const uint8_t *symbol = result.symbol;
    size_t symbol_length = result.symbol_length;
    if (result.is_ordinal) {
        int length = snprintf(ordinal, sizeof(ordinal), "#%u", (unsigned)result.ordinal);
        if (length < 0 || (size_t)length >= sizeof(ordinal)) {
            gak_format_fail("invalid PE import ordinal"); return NULL;
        }
        symbol = (const uint8_t *)ordinal;
        symbol_length = (size_t)length;
    }
    if (part == 1) return gak_dependency_text(symbol, symbol_length);
    if (part != 3) { gak_format_fail("invalid PE import field"); return NULL; }
    void *library_box = gak_dependency_text(result.library, result.library_length);
    if (!library_box) return NULL;
    void *symbol_box = gak_dependency_text(symbol, symbol_length);
    if (!symbol_box) {
        gak_dependency_text_free(library_box);
        return NULL;
    }
    uint64_t library_size = *(uint64_t *)library_box;
    uint64_t symbol_size = *(uint64_t *)symbol_box;
    if (library_size > SIZE_MAX - symbol_size - 1) {
        gak_dependency_text_free(library_box);
        gak_dependency_text_free(symbol_box);
        gak_format_fail("PE import summary too large"); return NULL;
    }
    size_t total = (size_t)(library_size + symbol_size + 1);
    char *joined = malloc(total);
    if (!joined) {
        gak_dependency_text_free(library_box);
        gak_dependency_text_free(symbol_box);
        gak_format_fail("native allocation failed"); return NULL;
    }
    memcpy(joined, (uint8_t *)library_box + 8, (size_t)library_size);
    joined[library_size] = '!';
    memcpy(joined + library_size + 1, (uint8_t *)symbol_box + 8,
           (size_t)symbol_size);
    gak_dependency_text_free(library_box);
    gak_dependency_text_free(symbol_box);
    void *summary = gak_format_box(joined, total);
    free(joined);
    return summary;
}

typedef struct {
    const uint8_t *text;
    size_t length;
    int32_t next;
} GakExportName;

typedef struct {
    uint64_t count;
    const uint8_t *name;
    size_t name_length;
    int named;
    uint64_t ordinal;
    uint64_t rva;
    const uint8_t *forwarder;
    size_t forwarder_length;
    int is_forwarder;
} GakExportSelection;

static int gak_pe_export_scan(const GakFormat *format, int64_t selected,
                              GakExportSelection *result) {
    if (format->kind != 1) {
        gak_format_fail("PE exports require a PE image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t pe_offset = gak_number(bytes, 0x3c, 4, 0);
    uint64_t optional = pe_offset + 24;
    uint64_t optional_size = gak_number(bytes, pe_offset + 20, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t directory_offset = format->bits == 32 ? 96 : 112;
    if (optional_size < count_offset + 4) {
        gak_format_fail("PE optional header has no data-directory count"); return 0;
    }
    if (!gak_number(bytes, optional + count_offset, 4, 0)) return 1;
    if (optional_size < directory_offset + 8) {
        gak_format_fail("PE export directory lies outside optional header"); return 0;
    }
    uint64_t directory_rva = gak_number(bytes, optional + directory_offset, 4, 0);
    uint64_t directory_size = gak_number(bytes, optional + directory_offset + 4, 4, 0);
    if (!directory_rva && !directory_size) return 1;
    if (!directory_rva || !directory_size) {
        gak_format_fail("incomplete PE export directory"); return 0;
    }
    if (directory_size < 40) {
        gak_format_fail("PE export directory is shorter than its header"); return 0;
    }
    uint64_t directory_end = directory_rva + directory_size;
    if (directory_end > (uint64_t)UINT32_MAX + 1u) {
        gak_format_fail("PE export directory outside PE address space"); return 0;
    }
    uint64_t header;
    if (!gak_dependency_map(format, 1, directory_rva, 40, &header)) return 0;
    uint64_t base = gak_number(bytes, header + 16, 4, 0);
    uint64_t address_count = gak_number(bytes, header + 20, 4, 0);
    uint64_t name_count = gak_number(bytes, header + 24, 4, 0);
    if (address_count > 10000 || name_count > 10000) {
        gak_format_fail("PE export table exceeds symbol limits"); return 0;
    }
    if (name_count && !address_count) {
        gak_format_fail("PE export names have no address table"); return 0;
    }
    uint64_t address_rva = gak_number(bytes, header + 28, 4, 0);
    uint64_t name_rva = gak_number(bytes, header + 32, 4, 0);
    uint64_t ordinal_rva = gak_number(bytes, header + 36, 4, 0);
    uint64_t address_table = 0, name_table = 0, ordinal_table = 0;
    if (address_count && !gak_dependency_map(format, 1, address_rva,
                                             address_count * 4u, &address_table)) return 0;
    if (name_count &&
        (!gak_dependency_map(format, 1, name_rva, name_count * 4u, &name_table) ||
         !gak_dependency_map(format, 1, ordinal_rva, name_count * 2u,
                             &ordinal_table))) return 0;
    int32_t *heads = NULL, *tails = NULL;
    GakExportName *names = NULL;
    if (address_count) {
        heads = malloc((size_t)address_count * sizeof(*heads));
        tails = malloc((size_t)address_count * sizeof(*tails));
        if (!heads || !tails) {
            gak_format_fail("native allocation failed"); goto failed;
        }
        for (uint64_t index = 0; index < address_count; index++)
            heads[index] = tails[index] = -1;
    }
    if (name_count) {
        names = calloc((size_t)name_count, sizeof(*names));
        if (!names) { gak_format_fail("native allocation failed"); goto failed; }
    }
    for (uint64_t index = 0; index < name_count; index++) {
        uint64_t text_rva = gak_number(bytes, name_table + index * 4u, 4, 0);
        uint64_t ordinal_index = gak_number(bytes, ordinal_table + index * 2u, 2, 0);
        if (ordinal_index >= address_count) {
            gak_format_fail("PE export name ordinal index out of range"); goto failed;
        }
        if (!gak_pe_text(format, text_rva, 4096,
                         &names[index].text, &names[index].length)) goto failed;
        names[index].next = -1;
        if (heads[ordinal_index] < 0) heads[ordinal_index] = (int32_t)index;
        else names[tails[ordinal_index]].next = (int32_t)index;
        tails[ordinal_index] = (int32_t)index;
    }
    for (uint64_t index = 0; index < address_count; index++) {
        uint64_t target_rva = gak_number(bytes, address_table + index * 4u, 4, 0);
        if (!target_rva) {
            if (heads[index] >= 0) {
                gak_format_fail("PE export name points to an empty address"); goto failed;
            }
            continue;
        }
        if (base > UINT32_MAX - index) {
            gak_format_fail("PE export ordinal outside u32 range"); goto failed;
        }
        uint64_t ordinal = base + index;
        const uint8_t *forwarder = NULL;
        size_t forwarder_length = 0;
        int is_forwarder = target_rva >= directory_rva && target_rva < directory_end;
        if (is_forwarder) {
            uint64_t available = directory_end - target_rva;
            if (available > 4096) available = 4096;
            if (!gak_pe_text(format, target_rva, available,
                             &forwarder, &forwarder_length)) goto failed;
        }
        int32_t name_index = heads[index];
        do {
            if (selected >= 0 && (uint64_t)selected == result->count) {
                result->named = name_index >= 0;
                result->name = name_index >= 0 ? names[name_index].text : NULL;
                result->name_length = name_index >= 0 ? names[name_index].length : 0;
                result->ordinal = ordinal;
                result->rva = target_rva;
                result->forwarder = forwarder;
                result->forwarder_length = forwarder_length;
                result->is_forwarder = is_forwarder;
            }
            result->count++;
            name_index = name_index >= 0 ? names[name_index].next : -1;
        } while (name_index >= 0);
    }
    free(heads); free(tails); free(names);
    return 1;
failed:
    free(heads); free(tails); free(names);
    return 0;
}

int64_t gak_native_formats_export_count(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakExportSelection result = {0};
    if (!gak_pe_export_scan(value, -1, &result)) return -1;
    return (int64_t)result.count;
}

int64_t gak_native_formats_export_number(const void *value, int64_t index,
                                          int address) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    if (index < 0) { gak_format_fail("export index out of range"); return -1; }
    GakExportSelection result = {0};
    if (!gak_pe_export_scan(value, index, &result)) return -1;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("export index out of range"); return -1;
    }
    if (address && result.is_forwarder) {
        gak_format_fail("forwarded export has no direct address"); return -1;
    }
    return (int64_t)(address ? result.rva : result.ordinal);
}

void *gak_native_formats_export_view(const void *value, int64_t index,
                                      int64_t count) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("export index out of range"); return NULL; }
    if (count < 0) {
        gak_format_fail("RVA view length must not be negative"); return NULL;
    }
    GakExportSelection result = {0};
    if (!gak_pe_export_scan(value, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("export index out of range"); return NULL;
    }
    if (result.is_forwarder) {
        gak_format_fail("forwarded export has no direct address"); return NULL;
    }
    return gak_pe_rva(value, result.rva, (uint64_t)count);
}

static void *gak_export_name(const GakExportSelection *result) {
    if (result->named)
        return gak_dependency_text(result->name, result->name_length);
    char ordinal[32];
    int length = snprintf(ordinal, sizeof(ordinal), "#%llu",
                          (unsigned long long)result->ordinal);
    if (length < 0 || (size_t)length >= sizeof(ordinal)) {
        gak_format_fail("invalid PE export ordinal"); return NULL;
    }
    return gak_format_box(ordinal, (size_t)length);
}

static void *gak_export_target(const GakExportSelection *result) {
    if (result->is_forwarder)
        return gak_dependency_text(result->forwarder, result->forwarder_length);
    char address[32];
    int length = snprintf(address, sizeof(address), "0x%llx",
                          (unsigned long long)result->rva);
    if (length < 0 || (size_t)length >= sizeof(address)) {
        gak_format_fail("invalid PE export address"); return NULL;
    }
    return gak_format_box(address, (size_t)length);
}

void *gak_native_formats_export_text(const void *value, int64_t index, int part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) { gak_format_fail("export index out of range"); return NULL; }
    GakExportSelection result = {0};
    if (!gak_pe_export_scan(value, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail("export index out of range"); return NULL;
    }
    if (part == 2) return (void *)(result.is_forwarder ? &text_forwarder : &text_rva);
    if (part == 0) return gak_export_name(&result);
    if (part == 1) return gak_export_target(&result);
    if (part != 3) { gak_format_fail("invalid PE export field"); return NULL; }
    void *name = gak_export_name(&result);
    if (!name) return NULL;
    void *target = gak_export_target(&result);
    if (!target) { gak_dependency_text_free(name); return NULL; }
    uint64_t name_size, target_size;
    memcpy(&name_size, name, 8);
    memcpy(&target_size, target, 8);
    char ordinal[32];
    int ordinal_length = result.named
        ? snprintf(ordinal, sizeof(ordinal), " (#%llu)",
                   (unsigned long long)result.ordinal) : 0;
    if (ordinal_length < 0 || (size_t)ordinal_length >= sizeof(ordinal)) {
        gak_dependency_text_free(name);
        gak_dependency_text_free(target);
        gak_format_fail("invalid PE export ordinal"); return NULL;
    }
    const char *connector = result.is_forwarder ? " -> " : " @ ";
    size_t connector_length = result.is_forwarder ? 4u : 3u;
    size_t total = (size_t)name_size + (size_t)ordinal_length + connector_length +
                   (size_t)target_size;
    char *joined = malloc(total);
    if (!joined) {
        gak_dependency_text_free(name);
        gak_dependency_text_free(target);
        gak_format_fail("native allocation failed"); return NULL;
    }
    size_t at = 0;
    memcpy(joined + at, (uint8_t *)name + 8, (size_t)name_size); at += (size_t)name_size;
    if (ordinal_length) {
        memcpy(joined + at, ordinal, (size_t)ordinal_length);
        at += (size_t)ordinal_length;
    }
    memcpy(joined + at, connector, connector_length); at += connector_length;
    memcpy(joined + at, (uint8_t *)target + 8, (size_t)target_size);
    gak_dependency_text_free(name);
    gak_dependency_text_free(target);
    void *summary = gak_format_box(joined, total);
    free(joined);
    return summary;
}

static int gak_elf_dependencies(const GakFormat *format, int64_t selected,
                                 uint64_t *count, const uint8_t **name,
                                 size_t *name_length) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    int big = format->big_endian != 0;
    uint64_t dynamic_offset = 0, dynamic_size = 0;
    int found = 0;
    for (uint64_t index = 0; index < format->program_count; index++) {
        uint64_t at = format->program_table + index * format->program_stride;
        if (gak_number(bytes, at, 4, big) != 2) continue;
        found = 1;
        dynamic_offset = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        dynamic_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        break;
    }
    if (!found) { *count = 0; return 1; }
    uint64_t entry_size = width * 2u;
    if (!dynamic_size || dynamic_size > 1024u * 1024u ||
        dynamic_size % entry_size) {
        gak_format_fail("invalid ELF dynamic table size"); return 0;
    }
    if (!gak_span(length, dynamic_offset, dynamic_size)) {
        gak_format_fail("ELF dynamic table outside captured Source"); return 0;
    }
    uint64_t string_va = 0, string_size = 0, needed = 0;
    int have_string_va = 0, have_string_size = 0, terminated = 0;
    for (uint64_t index = 0; index < dynamic_size / entry_size; index++) {
        uint64_t at = dynamic_offset + index * entry_size;
        uint64_t tag = gak_number(bytes, at, width, big);
        uint64_t value = gak_number(bytes, at + width, width, big);
        if (!tag) { terminated = 1; break; }
        if (tag == 1) {
            if (needed == 10000) {
                gak_format_fail("ELF needed libraries exceed 10000"); return 0;
            }
            needed++;
        } else if (tag == 5) {
            if (have_string_va++) { gak_format_fail("duplicate ELF DT_STRTAB"); return 0; }
            string_va = value;
        } else if (tag == 10) {
            if (have_string_size++) { gak_format_fail("duplicate ELF DT_STRSZ"); return 0; }
            string_size = value;
        }
    }
    if (!terminated) { gak_format_fail("ELF dynamic table has no DT_NULL terminator"); return 0; }
    if (!needed) { *count = 0; return 1; }
    if (!have_string_va) { gak_format_fail("ELF needed libraries lack DT_STRTAB"); return 0; }
    if (!have_string_size) { gak_format_fail("ELF needed libraries lack DT_STRSZ"); return 0; }
    if (!string_size || string_size > 16u * 1024u * 1024u) {
        gak_format_fail("invalid ELF dynamic string table size"); return 0;
    }
    uint64_t string_at;
    if (!gak_dependency_map(format, 0, string_va, string_size, &string_at)) return 0;
    uint64_t item = 0;
    for (uint64_t index = 0; index < dynamic_size / entry_size; index++) {
        uint64_t at = dynamic_offset + index * entry_size;
        uint64_t tag = gak_number(bytes, at, width, big);
        if (!tag) break;
        if (tag != 1) continue;
        uint64_t offset = gak_number(bytes, at + width, width, big);
        if (offset >= string_size) {
            gak_format_fail("ELF needed name offset out of range"); return 0;
        }
        uint64_t available = string_size - offset;
        if (available > 4097) available = 4097;
        uint64_t text_size = 0;
        while (text_size < available && bytes[string_at + offset + text_size]) text_size++;
        if (text_size == available) {
            gak_format_fail("unterminated or oversized ELF needed name"); return 0;
        }
        if (!text_size || text_size > 4096) {
            gak_format_fail("empty or oversized ELF needed name"); return 0;
        }
        if (selected >= 0 && (uint64_t)selected == item) {
            *name = bytes + string_at + offset;
            *name_length = (size_t)text_size;
        }
        item++;
    }
    *count = needed;
    return 1;
}

static int gak_dependency_scan(const GakFormat *format, int mode,
                                int64_t selected, uint64_t *count,
                                const uint8_t **name, size_t *name_length) {
    if (mode == 1 && format->kind != 2) {
        gak_format_fail("ELF needed libraries require an ELF image"); return 0;
    }
    if (mode == 2) {
        if (format->kind != 1) {
            gak_format_fail("PE delay dependencies require a PE image"); return 0;
        }
        return gak_pe_delay_dependencies(format, selected, count, name, name_length);
    }
    return format->kind == 1
        ? gak_pe_dependencies(format, selected, count, name, name_length)
        : gak_elf_dependencies(format, selected, count, name, name_length);
}

int64_t gak_native_formats_dependency_count(const void *value, int mode) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    uint64_t count = 0;
    const uint8_t *name = NULL;
    size_t length = 0;
    if (!gak_dependency_scan(value, mode, -1, &count, &name, &length)) return -1;
    return (int64_t)count;
}

void *gak_native_formats_dependency_name(const void *value, int64_t index,
                                          int mode) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) {
        gak_format_fail(mode == 1 ? "needed library index out of range"
                              : mode == 2 ? "delay dependency index out of range"
                                          : "dependency index out of range");
        return NULL;
    }
    uint64_t count = 0;
    const uint8_t *name = NULL;
    size_t length = 0;
    if (!gak_dependency_scan(value, mode, index, &count, &name, &length)) return NULL;
    if ((uint64_t)index >= count || !name) {
        gak_format_fail(mode == 1 ? "needed library index out of range"
                              : mode == 2 ? "delay dependency index out of range"
                                          : "dependency index out of range");
        return NULL;
    }
    return gak_dependency_text(name, length);
}

typedef struct {
    uint64_t count;
    const uint8_t *name;
    size_t name_length;
    uint64_t address;
    uint64_t size;
    uint16_t section;
    uint8_t binding;
    uint8_t kind;
    uint8_t visibility;
} GakSymbolSelection;

static int gak_elf_symbol_hash_count(const GakFormat *format, uint64_t hash_va,
                                     int gnu, uint64_t *count) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    int big = format->big_endian != 0;
    uint64_t at;
    if (!gak_dependency_map(format, 0, hash_va, gnu ? 16 : 8, &at)) return 0;
    uint64_t buckets = gak_number(bytes, at, 4, big);
    if (!gnu) {
        uint64_t chains = gak_number(bytes, at + 4, 4, big);
        if (buckets > 100000 || chains > 100000) {
            gak_format_fail("ELF hash table exceeds symbol limits"); return 0;
        }
        if (!gak_dependency_map(format, 0, hash_va,
                                (2u + buckets + chains) * 4u, &at)) return 0;
        *count = chains;
        return 1;
    }
    uint64_t first = gak_number(bytes, at + 4, 4, big);
    uint64_t bloom = gak_number(bytes, at + 8, 4, big);
    if (!buckets || !bloom || buckets > 100000 || bloom > 100000 ||
        first > 100000) {
        gak_format_fail("ELF GNU hash table exceeds symbol limits"); return 0;
    }
    uint64_t delta = 16u + bloom * (format->bits == 32 ? 4u : 8u);
    if (hash_va > UINT64_MAX - delta) {
        gak_format_fail("ELF GNU hash address overflow"); return 0;
    }
    uint64_t bucket_va = hash_va + delta;
    if (!gak_dependency_map(format, 0, bucket_va, buckets * 4u, &at)) return 0;
    uint64_t last = 0;
    for (uint64_t index = 0; index < buckets; index++) {
        uint64_t symbol = gak_number(bytes, at + index * 4u, 4, big);
        if (symbol && (symbol < first || symbol >= 100000)) {
            gak_format_fail("ELF GNU hash bucket refers outside dynamic symbols"); return 0;
        }
        if (symbol && symbol < last) {
            gak_format_fail("ELF GNU hash buckets are out of order"); return 0;
        }
        if (symbol > last) last = symbol;
    }
    if (!last) { *count = first; return 1; }
    delta = (buckets + last - first) * 4u;
    if (bucket_va > UINT64_MAX - delta) {
        gak_format_fail("ELF GNU hash address overflow"); return 0;
    }
    uint64_t chain_va = bucket_va + delta;
    for (uint64_t symbol = last; symbol < 100000; symbol++) {
        uint64_t step = (symbol - last) * 4u;
        if (chain_va > UINT64_MAX - step ||
            !gak_dependency_map(format, 0, chain_va + step, 4, &at)) return 0;
        if (gak_number(bytes, at, 4, big) & 1u) {
            if (!gak_dependency_map(format, 0, chain_va, step + 4, &at)) return 0;
            *count = symbol + 1;
            return 1;
        }
    }
    gak_format_fail("ELF GNU hash chain has no terminator within symbol limit");
    return 0;
}

static int gak_elf_symbol_table(const GakFormat *format, int static_table,
                                uint64_t *symbol_at,
                                uint64_t *symbol_count, uint64_t *string_at,
                                uint64_t *string_size) {
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    unsigned width = format->bits == 32 ? 4 : 8;
    uint64_t entry_size = width == 4 ? 16 : 24;
    int big = format->big_endian != 0;
    uint64_t dynsym = 0, found = 0;
    for (uint64_t index = 0; index < format->sections; index++) {
        uint64_t at = format->section_table + index * format->section_stride;
        if (gak_number(bytes, at + 4, 4, big) != (static_table ? 2u : 11u)) continue;
        if (found++) {
            gak_format_fail(static_table ? "multiple ELF static symbol sections" :
                                           "multiple ELF dynamic symbol sections"); return 0;
        }
        dynsym = at;
    }
    if (found) {
        uint64_t linked = gak_number(bytes, dynsym + (width == 4 ? 24 : 40), 4, big);
        uint64_t entry = gak_number(bytes, dynsym + (width == 4 ? 36 : 56), width, big);
        if (entry != entry_size) {
            gak_format_fail(static_table ? "invalid ELF static symbol entry size" :
                                           "invalid ELF dynamic symbol entry size"); return 0;
        }
        if (!linked || linked >= format->sections ||
            gak_number(bytes, format->section_table + linked * format->section_stride + 4,
                       4, big) != 3) {
            gak_format_fail(static_table ? "ELF static symbols need a linked SHT_STRTAB" :
                                           "ELF dynamic symbols need a linked SHT_STRTAB"); return 0;
        }
        uint64_t strings = format->section_table + linked * format->section_stride;
        uint64_t symbol_flags = gak_number(bytes, dynsym + 8, width, big);
        uint64_t string_flags = gak_number(bytes, strings + 8, width, big);
        if ((symbol_flags | string_flags) & 0x800u) {
            gak_format_fail(static_table ? "compressed ELF static symbol tables are unsupported" :
                                           "compressed ELF dynamic symbol tables are unsupported"); return 0;
        }
        uint64_t symbol_size = gak_number(bytes, dynsym + (width == 4 ? 20 : 32), width, big);
        if (symbol_size % entry_size) {
            gak_format_fail(static_table ? "ELF static symbol table has a partial entry" :
                                           "ELF dynamic symbol table has a partial entry"); return 0;
        }
        *symbol_at = gak_number(bytes, dynsym + (width == 4 ? 16 : 24), width, big);
        *symbol_count = symbol_size / entry_size;
        *string_at = gak_number(bytes, strings + (width == 4 ? 16 : 24), width, big);
        *string_size = gak_number(bytes, strings + (width == 4 ? 20 : 32), width, big);
        if (!gak_span(length, *symbol_at, symbol_size) ||
            !gak_span(length, *string_at, *string_size)) {
            gak_format_fail(static_table ? "ELF static symbol table outside captured Source" :
                                           "ELF dynamic symbol table outside captured Source"); return 0;
        }
        return 1;
    }
    if (static_table) { *symbol_count = 0; return 1; }
    uint64_t dynamic_at = 0, dynamic_size = 0;
    int dynamic_seen = 0;
    for (uint64_t index = 0; index < format->program_count; index++) {
        uint64_t at = format->program_table + index * format->program_stride;
        if (gak_number(bytes, at, 4, big) != 2) continue;
        dynamic_seen = 1;
        dynamic_at = gak_number(bytes, at + (width == 4 ? 4 : 8), width, big);
        dynamic_size = gak_number(bytes, at + (width == 4 ? 16 : 32), width, big);
        break;
    }
    if (!dynamic_seen) { *symbol_count = 0; return 1; }
    if (!dynamic_size || dynamic_size > 1024u * 1024u ||
        dynamic_size % (2u * width)) {
        gak_format_fail("invalid ELF dynamic table size"); return 0;
    }
    if (!gak_span(length, dynamic_at, dynamic_size)) {
        gak_format_fail("ELF dynamic table outside captured Source"); return 0;
    }
    static const uint64_t tags[] = {4, 5, 6, 10, 11, 0x6ffffef5u};
    uint64_t values[6] = {0};
    int seen[6] = {0};
    int terminated = 0;
    for (uint64_t index = 0; index < dynamic_size / (2u * width); index++) {
        uint64_t at = dynamic_at + index * (2u * width);
        uint64_t tag = gak_number(bytes, at, width, big);
        if (!tag) { terminated = 1; break; }
        for (size_t field = 0; field < 6; field++) {
            if (tag != tags[field]) continue;
            if (seen[field]) {
                gak_format_fail("duplicate ELF dynamic symbol tag"); return 0;
            }
            seen[field] = 1;
            values[field] = gak_number(bytes, at + width, width, big);
            break;
        }
    }
    if (!terminated) {
        gak_format_fail("ELF dynamic table has no DT_NULL terminator"); return 0;
    }
    if (!seen[2]) { *symbol_count = 0; return 1; }
    if (!seen[4] || values[4] != entry_size) {
        gak_format_fail("invalid ELF DT_SYMENT"); return 0;
    }
    if (!seen[1]) {
        gak_format_fail("ELF dynamic symbols lack DT_STRTAB"); return 0;
    }
    if (!seen[3]) {
        gak_format_fail("ELF dynamic symbols lack DT_STRSZ"); return 0;
    }
    if (!seen[0] && !seen[5]) {
        gak_format_fail("ELF dynamic symbol count needs DT_HASH or DT_GNU_HASH"); return 0;
    }
    if (values[3] > 16u * 1024u * 1024u) {
        gak_format_fail("ELF dynamic string table exceeds 16 MiB"); return 0;
    }
    if (!gak_elf_symbol_hash_count(format, seen[0] ? values[0] : values[5],
                                   !seen[0], symbol_count)) return 0;
    *string_size = values[3];
    *symbol_at = 0;
    *string_at = 0;
    if (*symbol_count &&
        !gak_dependency_map(format, 0, values[2], *symbol_count * entry_size,
                            symbol_at)) return 0;
    if (*string_size &&
        !gak_dependency_map(format, 0, values[1], *string_size,
                            string_at)) return 0;
    return 1;
}

static int gak_elf_symbol_scan(const GakFormat *format, int static_table,
                               int64_t selected,
                               GakSymbolSelection *result) {
    if (format->kind != 2) {
        gak_format_fail(static_table ? "ELF static symbols require an ELF image" :
                                       "ELF dynamic symbols require an ELF image"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    uint64_t symbols = 0, count = 0, strings = 0, string_size = 0;
    if (!gak_elf_symbol_table(format, static_table, &symbols, &count,
                              &strings, &string_size)) return 0;
    if (count > 100000) {
        gak_format_fail(static_table ? "ELF static symbols exceed 100000" :
                                       "ELF dynamic symbols exceed 100000"); return 0;
    }
    if (string_size > 16u * 1024u * 1024u) {
        gak_format_fail("ELF dynamic string table exceeds 16 MiB"); return 0;
    }
    uint64_t entry_size = format->bits == 32 ? 16 : 24;
    if (!gak_span(length, symbols, count * entry_size) ||
        !gak_span(length, strings, string_size)) {
        gak_format_fail(static_table ? "ELF static symbol table outside captured Source" :
                                       "ELF dynamic symbol table outside captured Source"); return 0;
    }
    result->count = count;
    uint64_t total_name_bytes = 0;
    int big = format->big_endian != 0;
    for (uint64_t index = 0; index < count; index++) {
        uint64_t at = symbols + index * entry_size;
        uint64_t name_offset = gak_number(bytes, at, 4, big);
        const uint8_t *name = NULL;
        size_t name_length = 0;
        if (name_offset) {
            if (name_offset >= string_size) {
                gak_format_fail(static_table ? "ELF static symbol name offset out of range" :
                                               "ELF dynamic symbol name offset out of range"); return 0;
            }
            uint64_t available = string_size - name_offset;
            if (available > 4097) available = 4097;
            while (name_length < available &&
                   bytes[strings + name_offset + name_length]) name_length++;
            if (name_length == available) {
                gak_format_fail(static_table ? "unterminated or oversized ELF static symbol name" :
                                               "unterminated or oversized ELF dynamic symbol name"); return 0;
            }
            if (!name_length || name_length > 4096) {
                gak_format_fail(static_table ? "empty or oversized ELF static symbol name" :
                                               "empty or oversized ELF dynamic symbol name"); return 0;
            }
            if (total_name_bytes > 16u * 1024u * 1024u - name_length) {
                gak_format_fail(static_table ? "ELF static symbol names exceed 16 MiB" :
                                               "ELF dynamic symbol names exceed 16 MiB"); return 0;
            }
            total_name_bytes += name_length;
            name = bytes + strings + name_offset;
        }
        if (selected < 0 || (uint64_t)selected != index) continue;
        uint64_t info_at = at + (entry_size == 16 ? 12 : 4);
        uint8_t info = bytes[info_at];
        result->name = name;
        result->name_length = name_length;
        result->binding = info >> 4;
        result->kind = info & 15u;
        result->visibility = bytes[info_at + 1] & 3u;
        result->section = (uint16_t)gak_number(bytes, info_at + 2, 2, big);
        result->address = gak_number(bytes, at + (entry_size == 16 ? 4 : 8),
                                     entry_size == 16 ? 4 : 8, big);
        result->size = gak_number(bytes, at + (entry_size == 16 ? 8 : 16),
                                  entry_size == 16 ? 4 : 8, big);
    }
    return 1;
}

int64_t gak_native_formats_symbol_count(const void *value, int static_table) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakSymbolSelection result = {0};
    if (!gak_elf_symbol_scan(value, static_table, -1, &result)) return -1;
    return (int64_t)result.count;
}

int64_t gak_native_formats_symbol_number(const void *value, int64_t index,
                                          int part, int static_table) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    if (index < 0) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return -1;
    }
    GakSymbolSelection result = {0};
    if (!gak_elf_symbol_scan(value, static_table, index, &result)) return -1;
    if ((uint64_t)index >= result.count) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return -1;
    }
    if (part == 0) {
        if (result.size > INT64_MAX) {
            gak_format_fail(static_table ? "static symbol size outside i64 range" :
                                           "dynamic symbol size outside i64 range"); return -1;
        }
        return (int64_t)result.size;
    }
    if (part == 1) return result.section;
    return result.section != 0;
}

uint64_t gak_native_formats_symbol_address_u64(const void *value, int64_t index,
                                                int static_table) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    if (index < 0) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return 0;
    }
    GakSymbolSelection result = {0};
    if (!gak_elf_symbol_scan(value, static_table, index, &result)) return 0;
    if ((uint64_t)index >= result.count) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return 0;
    }
    return result.address;
}

int64_t gak_native_formats_symbol_at_address(const void *value, uint64_t address,
                                              int static_table) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    const GakFormat *format = value;
    if (format->kind == 2 && format->file_type == 1) {
        gak_format_fail("symbol address lookup is unavailable for relocatable ELF");
        return -1;
    }
    GakSymbolSelection validated = {0};
    if (!gak_elf_symbol_scan(format, static_table, -1, &validated)) return -1;
    uint64_t symbols = 0, count = 0, strings = 0, string_size = 0;
    if (!gak_elf_symbol_table(format, static_table, &symbols, &count,
                              &strings, &string_size)) return -1;
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t entry_size = format->bits == 32 ? 16 : 24;
    int big = format->big_endian != 0;
    int64_t best = -1;
    uint64_t best_start = 0;
    for (uint64_t index = 0; index < validated.count; index++) {
        uint64_t at = symbols + index * entry_size;
        uint64_t section = gak_number(bytes, at + (entry_size == 16 ? 14 : 6), 2, big);
        if (!section) continue;
        uint64_t start = gak_number(bytes, at + (entry_size == 16 ? 4 : 8),
                                    entry_size == 16 ? 4 : 8, big);
        uint64_t size = gak_number(bytes, at + (entry_size == 16 ? 8 : 16),
                                   entry_size == 16 ? 4 : 8, big);
        if (address < start || (size ? address - start >= size : address != start)) continue;
        if (best < 0 || start > best_start) {
            best = (int64_t)index;
            best_start = start;
        }
    }
    if (best < 0) gak_format_fail("no ELF symbol covers address");
    return best;
}

int64_t gak_native_formats_symbol_at_address_at(const void *value,
                                                 uint64_t load_bias,
                                                 uint64_t address,
                                                 int static_table) {
    if (address < load_bias) {
        gak_formats_error = NULL;
        gak_format_fail("ELF VA is below load bias");
        return -1;
    }
    return gak_native_formats_symbol_at_address(value, address - load_bias,
                                                 static_table);
}

void *gak_native_formats_symbol_view(const void *value, int64_t index,
                                      int static_table) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    const GakFormat *format = value;
    if (format->kind == 2 && format->file_type == 1) {
        gak_format_fail("symbol view is unavailable for relocatable ELF");
        return NULL;
    }
    if (index < 0) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return NULL;
    }
    GakSymbolSelection symbol = {0};
    if (!gak_elf_symbol_scan(format, static_table, index, &symbol)) return NULL;
    if ((uint64_t)index >= symbol.count) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return NULL;
    }
    if (!symbol.section) { gak_format_fail("ELF symbol is undefined"); return NULL; }
    if (!symbol.size) { gak_format_fail("ELF symbol size is zero"); return NULL; }
    return gak_elf_va(format, symbol.address, symbol.size);
}

static const char *gak_elf_symbol_binding(uint8_t value) {
    switch (value) {
        case 0: return "local";
        case 1: return "global";
        case 2: return "weak";
        case 10: return "gnu_unique";
        default: return "unknown";
    }
}

static const char *gak_elf_symbol_kind(uint8_t value) {
    switch (value) {
        case 0: return "notype";
        case 1: return "object";
        case 2: return "function";
        case 3: return "section";
        case 4: return "file";
        case 5: return "common";
        case 6: return "tls";
        case 10: return "gnu_ifunc";
        default: return "unknown";
    }
}

static const char *gak_elf_symbol_visibility(uint8_t value) {
    switch (value) {
        case 0: return "default";
        case 1: return "internal";
        case 2: return "hidden";
        default: return "protected";
    }
}

static const char *gak_elf_symbol_role(const GakSymbolSelection *symbol) {
    if (!symbol->section) return "undefined";
    if ((symbol->binding == 1 || symbol->binding == 2 || symbol->binding == 10) &&
        (symbol->visibility == 0 || symbol->visibility == 3)) return "exported";
    return "local";
}

void *gak_native_formats_symbol_text(const void *value, int64_t index,
                                      int part, int static_table) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (index < 0) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return NULL;
    }
    GakSymbolSelection result = {0};
    if (!gak_elf_symbol_scan(value, static_table, index, &result)) return NULL;
    if ((uint64_t)index >= result.count) {
        gak_format_fail(static_table ? "static symbol index out of range" :
                                       "dynamic symbol index out of range"); return NULL;
    }
    if (part == 0) return gak_dependency_text(result.name, result.name_length);
    if (part == 5) {
        char address[19];
        int length = snprintf(address, sizeof(address), "0x%llx",
                              (unsigned long long)result.address);
        return length < 0 || (size_t)length >= sizeof(address) ? NULL
            : gak_format_box(address, (size_t)length);
    }
    if (part == 6) {
        void *name = result.name_length
            ? gak_dependency_text(result.name, result.name_length) : NULL;
        if (result.name_length && !name) return NULL;
        uint64_t name_size = 0;
        if (name) memcpy(&name_size, name, 8);
        const char *name_text = name ? (const char *)name + 8 : "(unnamed)";
        if (!name) name_size = 9;
        char summary[16512];
        int length = snprintf(summary, sizeof(summary), "%.*s [%s %s] @ 0x%llx",
                              (int)name_size, name_text, gak_elf_symbol_role(&result),
                              gak_elf_symbol_kind(result.kind),
                              (unsigned long long)result.address);
        if (name) gak_dependency_text_free(name);
        if (length < 0 || (size_t)length >= sizeof(summary)) {
            gak_format_fail("invalid dynamic symbol summary"); return NULL;
        }
        return gak_format_box(summary, (size_t)length);
    }
    const char *text = part == 1 ? gak_elf_symbol_binding(result.binding)
        : part == 2 ? gak_elf_symbol_kind(result.kind)
        : part == 3 ? gak_elf_symbol_visibility(result.visibility)
        : gak_elf_symbol_role(&result);
    return gak_format_box(text, strlen(text));
}

static const void *gak_format_status(int present) {
    return present ? (const void *)&text_present : (const void *)&text_absent;
}

static const void *gak_bind_now_status(const GakFormat *format) {
    if (format->bind_now == 0) return &text_unknown;
    return gak_format_status(format->bind_now == 2);
}

/* -1 = not applicable, 0 = absent, 1 = declared, 2 = incomplete metadata. */
static int gak_pe_directory_status(const GakFormat *format, unsigned index,
                                   uint64_t *field_at, uint64_t *field_value) {
    if (format->kind != 1) return -1;
    const GakSourceHead *source = format->source;
    uint64_t length = source->end - source->start;
    const uint8_t *bytes = source->backing + 8 + source->start;
    if (format->entry_at < 20) return 2;
    uint64_t optional = format->entry_at - 16;
    if (!gak_span(length, optional - 4, 2)) return 2;
    uint64_t optional_size = gak_number(bytes, optional - 4, 2, 0);
    uint64_t count_offset = format->bits == 32 ? 92 : 108;
    uint64_t first_offset = format->bits == 32 ? 96 : 112;
    if (optional_size < count_offset + 4 ||
        !gak_span(length, optional + count_offset, 4)) return 2;
    if (gak_number(bytes, optional + count_offset, 4, 0) <= index) return 0;
    uint64_t entry = first_offset + (uint64_t)index * 8;
    if (optional_size < entry + 8 || !gak_span(length, optional + entry, 8)) return 2;
    uint64_t rva = gak_number(bytes, optional + entry, 4, 0);
    uint64_t size = gak_number(bytes, optional + entry + 4, 4, 0);
    if (!rva && !size) return 0;
    if (!rva || !size) return 2;
    if (field_at) *field_at = optional + entry;
    if (field_value) *field_value = rva;
    return 1;
}

void *gak_native_formats_resource_directory_view(const void *value) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || format->kind != 1) {
        gak_format_fail("PE resources require a PE image"); return NULL;
    }
    uint64_t field_at = 0, rva = 0;
    int status = gak_pe_directory_status(format, 2u, &field_at, &rva);
    if (status == 0) {
        gak_format_fail("PE resource directory is absent"); return NULL;
    }
    if (status != 1) {
        gak_format_fail("incomplete PE resource directory"); return NULL;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t size = gak_number(bytes, field_at + 4, 4, 0);
    if (size < 16 || size > 16u * 1024u * 1024u) {
        gak_format_fail("PE resource directory size is outside the 16 B to 16 MiB limit");
        return NULL;
    }
    return gak_pe_rva(format, rva, size);
}

typedef struct {
    const uint8_t *root;
    uint64_t length;
    uint32_t labels[3];
    uint64_t rva;
    uint64_t size;
    uint64_t codepage;
} GakResourceInfo;

static int gak_resource_label(const uint8_t *root, uint64_t length,
                              uint32_t value, char *output, size_t capacity,
                              size_t *written) {
    if (!(value & 0x80000000u)) {
        if (value > UINT16_MAX) {
            gak_format_fail("PE resource numeric identifier exceeds 16 bits"); return 0;
        }
        if (output) {
            int count = snprintf(output, capacity, "#%u", value);
            if (count < 0 || (size_t)count >= capacity) {
                gak_format_fail("PE resource label output overflow"); return 0;
            }
            *written = (size_t)count;
        }
        return 1;
    }
    uint64_t at = value & 0x7fffffffu;
    if (!gak_span(length, at, 2)) {
        gak_format_fail("PE resource name outside directory"); return 0;
    }
    uint64_t units = gak_number(root, at, 2, 0);
    if (units > 4096) {
        gak_format_fail("PE resource name exceeds 4096 UTF-16 units"); return 0;
    }
    at += 2;
    if (!gak_span(length, at, units * 2)) {
        gak_format_fail("PE resource name outside directory"); return 0;
    }
    size_t used = 0;
    for (uint64_t index = 0; index < units; index++) {
        uint32_t codepoint = (uint32_t)gak_number(root, at + index * 2, 2, 0);
        if (codepoint >= 0xd800u && codepoint <= 0xdbffu) {
            if (++index >= units) {
                gak_format_fail("PE resource name is invalid UTF-16"); return 0;
            }
            uint32_t low = (uint32_t)gak_number(root, at + index * 2, 2, 0);
            if (low < 0xdc00u || low > 0xdfffu) {
                gak_format_fail("PE resource name is invalid UTF-16"); return 0;
            }
            codepoint = 0x10000u + ((codepoint - 0xd800u) << 10) + (low - 0xdc00u);
        } else if (codepoint >= 0xdc00u && codepoint <= 0xdfffu) {
            gak_format_fail("PE resource name is invalid UTF-16"); return 0;
        }
        if (output) {
            size_t width = codepoint < 0x80u ? 1 : codepoint < 0x800u ? 2 :
                           codepoint < 0x10000u ? 3 : 4;
            if (used + width > capacity) {
                gak_format_fail("PE resource label output overflow"); return 0;
            }
            if (width == 1) {
                output[used++] = (char)codepoint;
            } else if (width == 2) {
                output[used++] = (char)(0xc0u | (codepoint >> 6));
                output[used++] = (char)(0x80u | (codepoint & 0x3fu));
            } else if (width == 3) {
                output[used++] = (char)(0xe0u | (codepoint >> 12));
                output[used++] = (char)(0x80u | ((codepoint >> 6) & 0x3fu));
                output[used++] = (char)(0x80u | (codepoint & 0x3fu));
            } else {
                output[used++] = (char)(0xf0u | (codepoint >> 18));
                output[used++] = (char)(0x80u | ((codepoint >> 12) & 0x3fu));
                output[used++] = (char)(0x80u | ((codepoint >> 6) & 0x3fu));
                output[used++] = (char)(0x80u | (codepoint & 0x3fu));
            }
        }
    }
    if (output) *written = used;
    return 1;
}

static int gak_resource_dir(const uint8_t *root, uint64_t length, uint32_t at,
                            uint64_t *count, uint64_t *visited) {
    if (!gak_span(length, at, 16)) {
        gak_format_fail("PE resource directory header outside directory"); return 0;
    }
    *count = gak_number(root, at + 12, 2, 0) + gak_number(root, at + 14, 2, 0);
    if (*count > 10000 || *visited > 10000 - *count) {
        gak_format_fail("PE resource entry limit exceeded"); return 0;
    }
    *visited += *count;
    if (!gak_span(length, (uint64_t)at + 16, *count * 8)) {
        gak_format_fail("PE resource entries outside directory"); return 0;
    }
    return 1;
}

static int gak_resource_equals(const uint8_t *root, uint64_t length,
                               uint32_t value, const void *boxed) {
    if (!boxed) return 0;
    char text[16384];
    size_t text_length = 0;
    if (!gak_resource_label(root, length, value, text, sizeof(text), &text_length)) return 0;
    uint64_t wanted_length = 0;
    memcpy(&wanted_length, boxed, sizeof(wanted_length));
    return wanted_length == text_length &&
           memcmp((const uint8_t *)boxed + 8, text, text_length) == 0;
}

static int gak_resource_scan(const GakFormat *format, int64_t selected,
                             GakResourceInfo *out, uint64_t *count,
                             const void *filters[3], int64_t *found) {
    if (!format || format->kind != 1) {
        gak_format_fail("PE resources require a PE image"); return 0;
    }
    uint64_t field_at = 0, rva = 0;
    int status = gak_pe_directory_status(format, 2u, &field_at, &rva);
    *count = 0;
    if (status == 0) {
        if (selected >= 0) gak_format_fail("PE resource index out of range");
        return selected < 0;
    }
    if (status != 1) {
        gak_format_fail("incomplete PE resource directory"); return 0;
    }
    GakFormatRange *range = gak_native_formats_resource_directory_view(format);
    if (!range) return 0;
    const GakSourceHead *source = format->source;
    const uint8_t *root = source->backing + 8 + source->start + range->start;
    uint64_t length = range->end - range->start;
    free(range);
    format_memory -= sizeof(GakFormatRange);
    uint64_t visited = 0, kinds = 0;
    if (!gak_resource_dir(root, length, 0, &kinds, &visited)) return 0;
    for (uint64_t kind_index = 0; kind_index < kinds; kind_index++) {
        uint64_t at = 16 + kind_index * 8;
        uint32_t kind = (uint32_t)gak_number(root, at, 4, 0);
        uint32_t kind_target = (uint32_t)gak_number(root, at + 4, 4, 0);
        if (!gak_resource_label(root, length, kind, NULL, 0, NULL)) return 0;
        if (!(kind_target & 0x80000000u)) {
            gak_format_fail("PE resource entry does not point to a directory"); return 0;
        }
        uint32_t names_at = kind_target & 0x7fffffffu;
        uint64_t names = 0;
        if (!gak_resource_dir(root, length, names_at, &names, &visited)) return 0;
        for (uint64_t name_index = 0; name_index < names; name_index++) {
            at = (uint64_t)names_at + 16 + name_index * 8;
            uint32_t name = (uint32_t)gak_number(root, at, 4, 0);
            uint32_t name_target = (uint32_t)gak_number(root, at + 4, 4, 0);
            if (!gak_resource_label(root, length, name, NULL, 0, NULL)) return 0;
            if (!(name_target & 0x80000000u)) {
                gak_format_fail("PE resource entry does not point to a directory"); return 0;
            }
            uint32_t langs_at = name_target & 0x7fffffffu;
            uint64_t languages = 0;
            if (!gak_resource_dir(root, length, langs_at, &languages, &visited)) return 0;
            for (uint64_t language_index = 0; language_index < languages; language_index++) {
                at = (uint64_t)langs_at + 16 + language_index * 8;
                uint32_t language = (uint32_t)gak_number(root, at, 4, 0);
                uint32_t data_target = (uint32_t)gak_number(root, at + 4, 4, 0);
                if (!gak_resource_label(root, length, language, NULL, 0, NULL)) return 0;
                if (data_target & 0x80000000u) {
                    gak_format_fail("PE resource language points to a directory"); return 0;
                }
                uint32_t data_at = data_target & 0x7fffffffu;
                if (!gak_span(length, data_at, 16)) {
                    gak_format_fail("PE resource data entry outside directory"); return 0;
                }
                if (*count >= 10000) {
                    gak_format_fail("PE resource entry limit exceeded"); return 0;
                }
                if (filters && found && *found < 0) {
                    int match = gak_resource_equals(root, length, kind, filters[0]) &&
                                gak_resource_equals(root, length, name, filters[1]) &&
                                gak_resource_equals(root, length, language, filters[2]);
                    if (gak_formats_error) return 0;
                    if (match) *found = (int64_t)*count;
                }
                if ((int64_t)*count == selected && out) {
                    out->root = root; out->length = length;
                    out->labels[0] = kind; out->labels[1] = name;
                    out->labels[2] = language;
                    out->rva = gak_number(root, data_at, 4, 0);
                    out->size = gak_number(root, data_at + 4, 4, 0);
                    out->codepage = gak_number(root, data_at + 8, 4, 0);
                }
                (*count)++;
            }
        }
    }
    if (selected >= 0 && (uint64_t)selected >= *count) {
        gak_format_fail("PE resource index out of range"); return 0;
    }
    return 1;
}

int64_t gak_native_formats_resource_count(const void *value) {
    gak_formats_error = NULL;
    uint64_t count = 0;
    if (!gak_resource_scan(value, -1, NULL, &count, NULL, NULL)) return -1;
    return (int64_t)count;
}

int64_t gak_native_formats_resource_index(const void *value, const void *kind,
                                           const void *name, const void *language) {
    gak_formats_error = NULL;
    if (!kind || !name || !language) {
        gak_format_fail("invalid PE resource label"); return -1;
    }
    const void *filters[3] = {kind, name, language};
    uint64_t count = 0;
    int64_t found = -1;
    if (!gak_resource_scan(value, -1, NULL, &count, filters, &found)) return -1;
    if (found < 0) gak_format_fail("PE resource not found");
    return found;
}

void *gak_native_formats_resource_text(const void *value, int64_t index, int64_t part) {
    gak_formats_error = NULL;
    GakResourceInfo info = {0};
    uint64_t count = 0;
    if (index < 0 || part < 0 || part > 2 ||
        !gak_resource_scan(value, index, &info, &count, NULL, NULL)) {
        if (!gak_formats_error) gak_format_fail("PE resource index out of range");
        return NULL;
    }
    char text[16384];
    size_t length = 0;
    if (!gak_resource_label(info.root, info.length, info.labels[part],
                            text, sizeof(text), &length)) return NULL;
    return gak_format_box(text, length);
}

uint64_t gak_native_formats_resource_number(const void *value, int64_t index, int64_t part) {
    gak_formats_error = NULL;
    GakResourceInfo info = {0};
    uint64_t count = 0;
    if (index < 0 || part < 0 || part > 2 ||
        !gak_resource_scan(value, index, &info, &count, NULL, NULL)) {
        if (!gak_formats_error) gak_format_fail("PE resource index out of range");
        return 0;
    }
    return part == 0 ? info.rva : part == 1 ? info.size : info.codepage;
}

void *gak_native_formats_resource_data(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakResourceInfo info = {0};
    uint64_t count = 0;
    if (index < 0 || !gak_resource_scan(value, index, &info, &count, NULL, NULL)) {
        if (!gak_formats_error) gak_format_fail("PE resource index out of range");
        return NULL;
    }
    if (!info.size || info.size > 16u * 1024u * 1024u) {
        gak_format_fail("PE resource data size is outside the 1 B to 16 MiB limit");
        return NULL;
    }
    return gak_pe_rva(value, info.rva, info.size);
}

static int gak_pe_tls_number(const GakFormat *format, uint64_t rva,
                             unsigned width, uint64_t *value) {
    GakFormatRange *range = gak_pe_rva(format, rva, width);
    if (!range) return 0;
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    *value = gak_number(bytes, range->start, width, 0);
    free(range);
    format_memory -= sizeof(GakFormatRange);
    return 1;
}

static int gak_pe_tls_scan(const GakFormat *format, int64_t selected,
                            uint64_t *count, uint64_t *address) {
    if (format->kind != 1) {
        gak_format_fail("PE TLS callbacks require a PE image"); return 0;
    }
    uint64_t directory_at = 0, directory_rva = 0;
    int status = gak_pe_directory_status(format, 9u, &directory_at, &directory_rva);
    *count = 0;
    if (status == 0) return 1;
    if (status != 1) {
        gak_format_fail("incomplete PE TLS directory"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    unsigned width = format->bits == 32 ? 4u : 8u;
    unsigned required = width == 4 ? 24u : 40u;
    uint64_t declared_size = gak_number(bytes, directory_at + 4, 4, 0);
    if (declared_size < required) {
        gak_format_fail("PE TLS directory is shorter than its header"); return 0;
    }
    GakFormatRange *header = gak_pe_rva(format, directory_rva, required);
    if (!header) return 0;
    uint64_t callbacks_va = gak_number(bytes, header->start + 3u * width, width, 0);
    free(header);
    format_memory -= sizeof(GakFormatRange);
    if (!callbacks_va) return 1;
    uint64_t image_base = 0;
    if (!gak_pe_image_base(format, &image_base)) return 0;
    if (callbacks_va < image_base) {
        gak_format_fail("PE TLS callback table VA is below image base"); return 0;
    }
    uint64_t table_rva = callbacks_va - image_base;
    for (uint64_t index = 0; index <= 1024u; index++) {
        if (table_rva > UINT64_MAX - index * width) {
            gak_format_fail("PE TLS callback table RVA overflow"); return 0;
        }
        uint64_t callback = 0;
        if (!gak_pe_tls_number(format, table_rva + index * width, width, &callback)) return 0;
        if (!callback) return 1;
        if (index == 1024u) {
            gak_format_fail("PE TLS callback table exceeds 1024 entries"); return 0;
        }
        if (selected >= 0 && index == (uint64_t)selected) *address = callback;
        (*count)++;
    }
    return 1;
}

int64_t gak_native_formats_tls_callback_count(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    uint64_t count = 0, ignored = 0;
    if (!gak_pe_tls_scan(value, -1, &count, &ignored)) return -1;
    return (int64_t)count;
}

uint64_t gak_native_formats_tls_callback_address_u64(const void *value, int64_t index) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    if (index < 0) { gak_format_fail("TLS callback index out of range"); return 0; }
    uint64_t count = 0, address = 0;
    if (!gak_pe_tls_scan(value, index, &count, &address)) return 0;
    if ((uint64_t)index >= count) {
        gak_format_fail("TLS callback index out of range"); return 0;
    }
    return address;
}

uint64_t gak_native_formats_clr_field_u64(const void *value, int64_t part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    const GakFormat *format = value;
    if (format->kind != 1) {
        gak_format_fail("PE CLR header requires a PE image"); return 0;
    }
    if (part < 0 || part > 5) {
        gak_format_fail("unknown PE CLR field"); return 0;
    }
    uint64_t directory_at = 0, directory_rva = 0;
    int status = gak_pe_directory_status(format, 14u, &directory_at, &directory_rva);
    if (status == 0) {
        gak_format_fail("PE CLR directory is absent"); return 0;
    }
    if (status != 1) {
        gak_format_fail("incomplete PE CLR directory"); return 0;
    }
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t declared_size = gak_number(bytes, directory_at + 4, 4, 0);
    if (declared_size < 72) {
        gak_format_fail("PE CLR directory is shorter than its header"); return 0;
    }
    GakFormatRange *header = gak_pe_rva(format, directory_rva, 72);
    if (!header) return 0;
    uint64_t header_size = gak_number(bytes, header->start, 4, 0);
    if (header_size < 72 || header_size > declared_size) {
        free(header);
        format_memory -= sizeof(GakFormatRange);
        gak_format_fail("invalid PE CLR header size"); return 0;
    }
    static const unsigned offsets[] = {4, 6, 8, 12, 16, 20};
    unsigned width = part < 2 ? 2u : 4u;
    uint64_t result = gak_number(bytes, header->start + offsets[part], width, 0);
    free(header);
    format_memory -= sizeof(GakFormatRange);
    return result;
}

typedef struct {
    const uint8_t *version;
    uint64_t version_len;
    uint64_t count;
    const uint8_t *name;
    uint64_t name_len;
    uint64_t rva;
    uint64_t size;
    const uint8_t *table;
    uint64_t table_size;
    const uint8_t *strings;
    uint64_t strings_size;
    const uint8_t *blob;
    uint64_t blob_size;
    uint64_t blob_rva;
    uint64_t blob_offset;
    const uint8_t *guid;
    uint64_t guid_size;
} GakClrMetadataInfo;

static int gak_clr_utf8_valid(const uint8_t *bytes, uint64_t length) {
    for (uint64_t at = 0; at < length;) {
        uint8_t first = bytes[at];
        if (first < 0x80) { at++; continue; }
        unsigned width = first >= 0xc2 && first <= 0xdf ? 2u
            : first >= 0xe0 && first <= 0xef ? 3u
            : first >= 0xf0 && first <= 0xf4 ? 4u : 0u;
        if (!width || width > length - at) return 0;
        uint8_t second = bytes[at + 1];
        if (second < 0x80 || second > 0xbf ||
            (first == 0xe0 && second < 0xa0) ||
            (first == 0xed && second > 0x9f) ||
            (first == 0xf0 && second < 0x90) ||
            (first == 0xf4 && second > 0x8f)) return 0;
        for (unsigned index = 2; index < width; index++)
            if (bytes[at + index] < 0x80 || bytes[at + index] > 0xbf) return 0;
        at += width;
    }
    return 1;
}

static int gak_pe_clr_metadata_scan(const GakFormat *format, int64_t selected,
                                     GakClrMetadataInfo *info) {
    uint64_t root_rva = gak_native_formats_clr_field_u64(format, 2);
    if (gak_formats_error) return 0;
    uint64_t root_size = gak_native_formats_clr_field_u64(format, 3);
    if (gak_formats_error) return 0;
    if (root_size < 24) {
        gak_format_fail("PE CLR metadata root is too short"); return 0;
    }
    GakFormatRange *mapped = gak_pe_rva(format, root_rva, root_size);
    if (!mapped) return 0;
    const GakSourceHead *source = format->source;
    const uint8_t *data = source->backing + 8 + source->start + mapped->start;
    int ok = 0;
    if (gak_number(data, 0, 4, 0) != 0x424a5342u) {
        gak_format_fail("invalid PE CLR metadata signature"); goto cleanup;
    }
    uint64_t version_bytes = gak_number(data, 12, 4, 0);
    if (version_bytes < 4 || version_bytes > 256 || version_bytes % 4) {
        gak_format_fail("invalid PE CLR metadata version length"); goto cleanup;
    }
    uint64_t headers = 16 + version_bytes;
    if (headers + 4 > root_size) {
        gak_format_fail("truncated PE CLR metadata root"); goto cleanup;
    }
    uint64_t version_len = 0;
    while (version_len < version_bytes && data[16 + version_len]) version_len++;
    if (version_len == version_bytes) {
        gak_format_fail("unterminated PE CLR metadata version"); goto cleanup;
    }
    if (!gak_clr_utf8_valid(data + 16, version_len)) {
        gak_format_fail("invalid PE CLR metadata version UTF-8"); goto cleanup;
    }
    info->version = data + 16;
    info->version_len = version_len;
    info->count = gak_number(data, headers + 2, 2, 0);
    if (info->count > 64) {
        gak_format_fail("PE CLR metadata stream count exceeds 64"); goto cleanup;
    }
    const uint8_t *seen_names[64] = {0};
    uint64_t seen_lengths[64] = {0};
    uint64_t cursor = headers + 4;
    for (uint64_t index = 0; index < info->count; index++) {
        if (cursor > root_size || root_size - cursor < 8) {
            gak_format_fail("truncated PE CLR stream header"); goto cleanup;
        }
        uint64_t relative = gak_number(data, cursor, 4, 0);
        uint64_t size = gak_number(data, cursor + 4, 4, 0);
        if (relative > root_size || size > root_size - relative) {
            gak_format_fail("PE CLR stream outside metadata root"); goto cleanup;
        }
        uint64_t name_at = cursor + 8;
        uint64_t available = root_size - name_at;
        uint64_t name_len = 0;
        while (name_len < available && name_len < 33 && data[name_at + name_len]) name_len++;
        if (!name_len || name_len > 32 || name_len == available) {
            gak_format_fail("invalid PE CLR stream name"); goto cleanup;
        }
        for (uint64_t byte = 0; byte < name_len; byte++) {
            if (data[name_at + byte] < 0x21 || data[name_at + byte] > 0x7e) {
                gak_format_fail("invalid PE CLR stream name"); goto cleanup;
            }
        }
        for (uint64_t previous = 0; previous < index; previous++) {
            if (seen_lengths[previous] == name_len &&
                memcmp(seen_names[previous], data + name_at, (size_t)name_len) == 0) {
                gak_format_fail("duplicate PE CLR stream name"); goto cleanup;
            }
        }
        seen_names[index] = data + name_at;
        seen_lengths[index] = name_len;
        uint64_t padded = (name_len + 4) & ~3u;
        if (padded > available) {
            gak_format_fail("truncated PE CLR stream name"); goto cleanup;
        }
        if (selected >= 0 && (uint64_t)selected == index) {
            info->name = data + name_at;
            info->name_len = name_len;
            info->rva = root_rva + relative;
            info->size = size;
        }
        if (!info->table && name_len == 2 && data[name_at] == '#' &&
            (data[name_at + 1] == '~' || data[name_at + 1] == '-')) {
            info->table = data + relative;
            info->table_size = size;
        }
        if (name_len == 8 && memcmp(data + name_at, "#Strings", 8) == 0) {
            info->strings = data + relative;
            info->strings_size = size;
        }
        if (name_len == 5 && memcmp(data + name_at, "#Blob", 5) == 0) {
            info->blob = data + relative;
            info->blob_size = size;
            info->blob_rva = root_rva + relative;
            info->blob_offset = mapped->start + relative;
        }
        if (name_len == 5 && memcmp(data + name_at, "#GUID", 5) == 0) {
            info->guid = data + relative;
            info->guid_size = size;
        }
        cursor = name_at + padded;
    }
    ok = 1;
cleanup:
    free(mapped);
    format_memory -= sizeof(GakFormatRange);
    return ok;
}

void *gak_native_formats_clr_metadata_version(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return NULL;
    return gak_format_box((const char *)info.version, (size_t)info.version_len);
}

int64_t gak_native_formats_clr_stream_count(const void *value) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return -1; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return -1;
    return (int64_t)info.count;
}

static int gak_pe_clr_stream_select(const void *value, int64_t index,
                                     GakClrMetadataInfo *info) {
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    if (index < 0) { gak_format_fail("PE CLR stream index out of range"); return 0; }
    if (!gak_pe_clr_metadata_scan(value, index, info)) return 0;
    if ((uint64_t)index >= info->count) {
        gak_format_fail("PE CLR stream index out of range"); return 0;
    }
    return 1;
}

void *gak_native_formats_clr_stream_name(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_stream_select(value, index, &info)) return NULL;
    return gak_format_box((const char *)info.name, (size_t)info.name_len);
}

void *gak_native_formats_clr_string(const void *value, int64_t offset) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (offset < 0) {
        gak_format_fail("PE CLR string offset out of range"); return NULL;
    }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return NULL;
    if (!info.strings) {
        gak_format_fail("PE CLR metadata has no #Strings heap"); return NULL;
    }
    if ((uint64_t)offset >= info.strings_size) {
        gak_format_fail("PE CLR string offset out of range"); return NULL;
    }
    const uint8_t *start = info.strings + (uint64_t)offset;
    uint64_t remaining = info.strings_size - (uint64_t)offset;
    uint64_t length = 0;
    while (length < remaining && length <= 4096 && start[length]) length++;
    if (length > 4096) {
        gak_format_fail("PE CLR string exceeds 4096 bytes"); return NULL;
    }
    if (length == remaining) {
        gak_format_fail("unterminated PE CLR string"); return NULL;
    }
    if (!gak_clr_utf8_valid(start, length)) {
        gak_format_fail("invalid PE CLR string UTF-8"); return NULL;
    }
    return gak_format_box((const char *)start, (size_t)length);
}

void *gak_native_formats_clr_blob(const void *value, int64_t offset) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    if (offset < 0) {
        gak_format_fail("PE CLR blob offset out of range"); return NULL;
    }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return NULL;
    if (!info.blob) {
        gak_format_fail("PE CLR metadata has no #Blob heap"); return NULL;
    }
    if ((uint64_t)offset >= info.blob_size) {
        gak_format_fail("PE CLR blob offset out of range"); return NULL;
    }
    const uint8_t *data = info.blob + (uint64_t)offset;
    uint64_t available = info.blob_size - (uint64_t)offset;
    uint8_t first = data[0];
    uint64_t prefix, length;
    if (!(first & 0x80)) {
        prefix = 1; length = first;
    } else if ((first & 0xc0) == 0x80) {
        if (available < 2) {
            gak_format_fail("truncated PE CLR blob length"); return NULL;
        }
        prefix = 2; length = ((uint64_t)(first & 0x3f) << 8) | data[1];
    } else if ((first & 0xe0) == 0xc0) {
        if (available < 4) {
            gak_format_fail("truncated PE CLR blob length"); return NULL;
        }
        prefix = 4;
        length = ((uint64_t)(first & 0x1f) << 24) |
                 ((uint64_t)data[1] << 16) | ((uint64_t)data[2] << 8) | data[3];
    } else {
        gak_format_fail("invalid PE CLR blob length prefix"); return NULL;
    }
    if ((prefix == 2 && length < 128) || (prefix == 4 && length < 0x4000)) {
        gak_format_fail("noncanonical PE CLR blob length"); return NULL;
    }
    if (length > 16u * 1024u * 1024u) {
        gak_format_fail("PE CLR blob exceeds 16 MiB"); return NULL;
    }
    if (length > available - prefix) {
        gak_format_fail("PE CLR blob exceeds #Blob heap"); return NULL;
    }
    const GakFormat *format = value;
    uint64_t start = info.blob_offset + (uint64_t)offset + prefix;
    uint64_t rva = info.blob_rva + (uint64_t)offset + prefix;
    return gak_format_range(format, start, start + length, 1, rva);
}

void *gak_native_formats_clr_guid(const void *value, int64_t index) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return NULL;
    if (!info.guid) {
        gak_format_fail("PE CLR metadata has no #GUID heap"); return NULL;
    }
    if (info.guid_size % 16) {
        gak_format_fail("invalid PE CLR #GUID heap size"); return NULL;
    }
    if (index <= 0 || (uint64_t)(index - 1) >= info.guid_size / 16) {
        gak_format_fail("PE CLR GUID index out of range"); return NULL;
    }
    const uint8_t *data = info.guid + ((uint64_t)(index - 1) * 16);
    char text[37];
    int count = snprintf(text, sizeof(text),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        data[3], data[2], data[1], data[0], data[5], data[4], data[7], data[6],
        data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]);
    if (count != 36) { gak_format_fail("cannot format PE CLR GUID"); return NULL; }
    return gak_format_box(text, 36);
}

void *gak_native_formats_clr_module_text(const void *value, int64_t part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return NULL;
    if (!info.table) {
        gak_format_fail("PE CLR metadata has no table stream"); return NULL;
    }
    if (info.table_size < 24) {
        gak_format_fail("PE CLR table stream is shorter than its header"); return NULL;
    }
    uint64_t valid = gak_number(info.table, 8, 8, 0);
    unsigned count = 0;
    for (unsigned bit = 0; bit < 64; bit++) count += (unsigned)((valid >> bit) & 1u);
    uint64_t row_bytes = (uint64_t)count * 4u;
    if (row_bytes > info.table_size - 24u) {
        gak_format_fail("truncated PE CLR table row counts"); return NULL;
    }
    if (!(valid & 1u) || gak_number(info.table, 24, 4, 0) != 1) {
        gak_format_fail("PE CLR Module table must have one row"); return NULL;
    }
    uint64_t strings_width = info.table[6] & 1u ? 4u : 2u;
    uint64_t guid_width = info.table[6] & 2u ? 4u : 2u;
    uint64_t row = 24u + row_bytes;
    if (row + 2u + strings_width + 3u * guid_width > info.table_size) {
        gak_format_fail("truncated PE CLR Module row"); return NULL;
    }
    uint64_t name = gak_number(info.table, row + 2u, strings_width, 0);
    uint64_t mvid = gak_number(info.table, row + 2u + strings_width, guid_width, 0);
    if (!name) { gak_format_fail("PE CLR Module name is empty"); return NULL; }
    return part == 0 ? gak_native_formats_clr_string(value, (int64_t)name)
                     : gak_native_formats_clr_guid(value, (int64_t)mvid);
}

static int gak_clr_type_ref_fields(const void *value, int64_t index,
                                   uint64_t *name, uint64_t *namespace,
                                   uint64_t *scope) {
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return 0;
    if (!info.table) {
        gak_format_fail("PE CLR metadata has no table stream"); return 0;
    }
    if (info.table_size < 24) {
        gak_format_fail("PE CLR table stream is shorter than its header"); return 0;
    }
    uint64_t valid = gak_number(info.table, 8, 8, 0);
    unsigned count = 0;
    for (unsigned bit = 0; bit < 64; bit++) count += (unsigned)((valid >> bit) & 1u);
    uint64_t row_bytes = (uint64_t)count * 4u;
    if (row_bytes > info.table_size - 24u) {
        gak_format_fail("truncated PE CLR table row counts"); return 0;
    }
    uint64_t rows[64] = {0};
    uint64_t cursor = 24;
    for (unsigned bit = 0; bit < 64; bit++) {
        if ((valid >> bit) & 1u) {
            rows[bit] = gak_number(info.table, cursor, 4, 0);
            cursor += 4;
        }
    }
    if (index <= 0 || (uint64_t)index > rows[1]) {
        gak_format_fail("PE CLR TypeRef index out of range"); return 0;
    }
    uint64_t strings_width = info.table[6] & 1u ? 4u : 2u;
    uint64_t guid_width = info.table[6] & 2u ? 4u : 2u;
    uint64_t scope_width = rows[0] >= (1u << 14) || rows[1] >= (1u << 14) ||
        rows[26] >= (1u << 14) || rows[35] >= (1u << 14) ? 4u : 2u;
    uint64_t module_size = 2u + strings_width + 3u * guid_width;
    uint64_t type_ref_size = scope_width + 2u * strings_width;
    uint64_t start = cursor + rows[0] * module_size +
        ((uint64_t)index - 1u) * type_ref_size;
    if (start > info.table_size || type_ref_size > info.table_size - start) {
        gak_format_fail("truncated PE CLR TypeRef row"); return 0;
    }
    *name = gak_number(info.table, start + scope_width, strings_width, 0);
    *namespace = gak_number(info.table, start + scope_width + strings_width,
                            strings_width, 0);
    *scope = gak_number(info.table, start, scope_width, 0);
    if (!*name) { gak_format_fail("PE CLR TypeRef name is empty"); return 0; }
    return 1;
}

void *gak_native_formats_clr_type_ref_text(const void *value, int64_t index, int64_t part) {
    gak_formats_error = NULL;
    uint64_t name = 0, namespace = 0, scope = 0;
    if (!gak_clr_type_ref_fields(value, index, &name, &namespace, &scope)) return NULL;
    return gak_native_formats_clr_string(value, (int64_t)(part == 0 ? name : namespace));
}

void *gak_native_formats_clr_type_text(const void *value, int64_t index, int64_t part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return NULL; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return NULL;
    if (!info.table) {
        gak_format_fail("PE CLR metadata has no table stream"); return NULL;
    }
    if (info.table_size < 24) {
        gak_format_fail("PE CLR table stream is shorter than its header"); return NULL;
    }
    uint64_t valid = gak_number(info.table, 8, 8, 0);
    unsigned count = 0;
    for (unsigned bit = 0; bit < 64; bit++) count += (unsigned)((valid >> bit) & 1u);
    uint64_t row_bytes = (uint64_t)count * 4u;
    if (row_bytes > info.table_size - 24u) {
        gak_format_fail("truncated PE CLR table row counts"); return NULL;
    }
    uint64_t rows[64] = {0};
    uint64_t cursor = 24;
    for (unsigned bit = 0; bit < 64; bit++) {
        if ((valid >> bit) & 1u) {
            rows[bit] = gak_number(info.table, cursor, 4, 0);
            cursor += 4;
        }
    }
    if (index <= 0 || (uint64_t)index > rows[2]) {
        gak_format_fail("PE CLR TypeDef index out of range"); return NULL;
    }
    uint64_t strings_width = info.table[6] & 1u ? 4u : 2u;
    uint64_t guid_width = info.table[6] & 2u ? 4u : 2u;
    uint64_t scope_width = rows[0] >= (1u << 14) || rows[1] >= (1u << 14) ||
        rows[26] >= (1u << 14) || rows[35] >= (1u << 14) ? 4u : 2u;
    uint64_t extends_width = rows[1] >= (1u << 14) || rows[2] >= (1u << 14) ||
        rows[27] >= (1u << 14) ? 4u : 2u;
    uint64_t field_rows = valid & (1u << 3) ? rows[3] : rows[4];
    uint64_t method_rows = valid & (1u << 5) ? rows[5] : rows[6];
    uint64_t field_width = field_rows >= (1u << 16) ? 4u : 2u;
    uint64_t method_width = method_rows >= (1u << 16) ? 4u : 2u;
    uint64_t module_size = 2u + strings_width + 3u * guid_width;
    uint64_t type_ref_size = scope_width + 2u * strings_width;
    uint64_t type_size = 4u + 2u * strings_width + extends_width + field_width + method_width;
    uint64_t start = cursor + rows[0] * module_size + rows[1] * type_ref_size +
        ((uint64_t)index - 1u) * type_size;
    if (start > info.table_size || type_size > info.table_size - start) {
        gak_format_fail("truncated PE CLR TypeDef row"); return NULL;
    }
    uint64_t name = gak_number(info.table, start + 4u, strings_width, 0);
    uint64_t namespace = gak_number(info.table, start + 4u + strings_width, strings_width, 0);
    if (!name) { gak_format_fail("PE CLR TypeDef name is empty"); return NULL; }
    return gak_native_formats_clr_string(value, (int64_t)(part == 0 ? name : namespace));
}

static int gak_clr_method_fields(const void *value, int64_t index,
                                 uint64_t *rva, uint64_t *impl_flags,
                                 uint64_t *flags, uint64_t *name,
                                 uint64_t *signature) {
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return 0;
    if (!info.table) {
        gak_format_fail("PE CLR metadata has no table stream"); return 0;
    }
    if (info.table_size < 24) {
        gak_format_fail("PE CLR table stream is shorter than its header"); return 0;
    }
    uint64_t valid = gak_number(info.table, 8, 8, 0);
    unsigned count = 0;
    for (unsigned bit = 0; bit < 64; bit++) count += (unsigned)((valid >> bit) & 1u);
    uint64_t row_bytes = (uint64_t)count * 4u;
    if (row_bytes > info.table_size - 24u) {
        gak_format_fail("truncated PE CLR table row counts"); return 0;
    }
    uint64_t rows[64] = {0};
    uint64_t cursor = 24;
    for (unsigned bit = 0; bit < 64; bit++) {
        if ((valid >> bit) & 1u) {
            rows[bit] = gak_number(info.table, cursor, 4, 0);
            cursor += 4;
        }
    }
    if (index <= 0 || (uint64_t)index > rows[6]) {
        gak_format_fail("PE CLR MethodDef index out of range"); return 0;
    }
    uint64_t strings_width = info.table[6] & 1u ? 4u : 2u;
    uint64_t guid_width = info.table[6] & 2u ? 4u : 2u;
    uint64_t blob_width = info.table[6] & 4u ? 4u : 2u;
    uint64_t scope_width = rows[0] >= (1u << 14) || rows[1] >= (1u << 14) ||
        rows[26] >= (1u << 14) || rows[35] >= (1u << 14) ? 4u : 2u;
    uint64_t extends_width = rows[1] >= (1u << 14) || rows[2] >= (1u << 14) ||
        rows[27] >= (1u << 14) ? 4u : 2u;
    uint64_t field_rows = valid & (1u << 3) ? rows[3] : rows[4];
    uint64_t method_rows = valid & (1u << 5) ? rows[5] : rows[6];
    uint64_t param_rows = valid & (1u << 7) ? rows[7] : rows[8];
    uint64_t field_width = field_rows >= (1u << 16) ? 4u : 2u;
    uint64_t method_width = method_rows >= (1u << 16) ? 4u : 2u;
    uint64_t param_width = param_rows >= (1u << 16) ? 4u : 2u;
    uint64_t sizes[6] = {
        2u + strings_width + 3u * guid_width,
        scope_width + 2u * strings_width,
        4u + 2u * strings_width + extends_width + field_width + method_width,
        rows[4] >= (1u << 16) ? 4u : 2u,
        2u + strings_width + blob_width,
        rows[6] >= (1u << 16) ? 4u : 2u,
    };
    uint64_t start = cursor;
    for (unsigned bit = 0; bit < 6; bit++) start += rows[bit] * sizes[bit];
    uint64_t method_size = 8u + strings_width + blob_width + param_width;
    start += ((uint64_t)index - 1u) * method_size;
    if (start > info.table_size || method_size > info.table_size - start) {
        gak_format_fail("truncated PE CLR MethodDef row"); return 0;
    }
    *rva = gak_number(info.table, start, 4, 0);
    *impl_flags = gak_number(info.table, start + 4u, 2, 0);
    *flags = gak_number(info.table, start + 6u, 2, 0);
    *name = gak_number(info.table, start + 8u, strings_width, 0);
    *signature = gak_number(info.table, start + 8u + strings_width, blob_width, 0);
    if (!*name) {
        gak_format_fail("PE CLR MethodDef name is empty"); return 0;
    }
    return 1;
}

void *gak_native_formats_clr_method_name(const void *value, int64_t index) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return NULL;
    return gak_native_formats_clr_string(value, (int64_t)name);
}

uint64_t gak_native_formats_clr_method_rva(const void *value, int64_t index) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return 0;
    return rva;
}

uint64_t gak_native_formats_clr_method_impl_flags(const void *value, int64_t index) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return 0;
    return impl_flags;
}

uint64_t gak_native_formats_clr_method_flags(const void *value, int64_t index) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return 0;
    return flags;
}

uint64_t gak_native_formats_clr_method_owner(const void *value, int64_t index) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return 0;
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return 0;
    if (!info.table || info.table_size < 24u) {
        gak_format_fail("PE CLR metadata has no table stream"); return 0;
    }
    uint64_t valid = gak_number(info.table, 8, 8, 0);
    unsigned count = 0;
    for (unsigned bit = 0; bit < 64; bit++) count += (unsigned)((valid >> bit) & 1u);
    if ((uint64_t)count * 4u > info.table_size - 24u) {
        gak_format_fail("truncated PE CLR table row counts"); return 0;
    }
    uint64_t rows[64] = {0};
    uint64_t cursor = 24;
    for (unsigned bit = 0; bit < 64; bit++) {
        if ((valid >> bit) & 1u) {
            rows[bit] = gak_number(info.table, cursor, 4, 0);
            cursor += 4;
        }
    }
    uint64_t strings_width = info.table[6] & 1u ? 4u : 2u;
    uint64_t guid_width = info.table[6] & 2u ? 4u : 2u;
    uint64_t blob_width = info.table[6] & 4u ? 4u : 2u;
    uint64_t scope_width = rows[0] >= (1u << 14) || rows[1] >= (1u << 14) ||
        rows[26] >= (1u << 14) || rows[35] >= (1u << 14) ? 4u : 2u;
    uint64_t extends_width = rows[1] >= (1u << 14) || rows[2] >= (1u << 14) ||
        rows[27] >= (1u << 14) ? 4u : 2u;
    uint64_t field_count = valid & (1u << 3) ? rows[3] : rows[4];
    uint64_t method_count = valid & (1u << 5) ? rows[5] : rows[6];
    uint64_t field_width = field_count >= (1u << 16) ? 4u : 2u;
    uint64_t method_width = method_count >= (1u << 16) ? 4u : 2u;
    uint64_t field_ptr_width = rows[4] >= (1u << 16) ? 4u : 2u;
    uint64_t method_ptr_width = rows[6] >= (1u << 16) ? 4u : 2u;
    uint64_t type_size = 4u + 2u * strings_width + extends_width + field_width + method_width;
    uint64_t type_start = cursor + rows[0] * (2u + strings_width + 3u * guid_width) +
        rows[1] * (scope_width + 2u * strings_width);
    uint64_t type_bytes = rows[2] * type_size;
    if (type_start > info.table_size || type_bytes > info.table_size - type_start) {
        gak_format_fail("truncated PE CLR TypeDef table"); return 0;
    }
    uint64_t ptr_start = type_start + type_bytes + rows[3] * field_ptr_width +
        rows[4] * (2u + strings_width + blob_width);
    if ((valid & (1u << 5)) &&
        (ptr_start > info.table_size ||
         rows[5] * method_ptr_width > info.table_size - ptr_start)) {
        gak_format_fail("truncated PE CLR MethodPtr table"); return 0;
    }
    uint64_t previous = 1, owner = 0;
    for (uint64_t type_index = 1; type_index <= rows[2] + 1u; type_index++) {
        uint64_t next = method_count + 1u;
        if (type_index <= rows[2]) {
            uint64_t row = type_start + (type_index - 1u) * type_size;
            next = gak_number(info.table, row + 4u + 2u * strings_width +
                extends_width + field_width, method_width, 0);
        }
        if (next < previous || next > method_count + 1u ||
            (type_index == 1u && next != 1u)) {
            gak_format_fail("invalid PE CLR TypeDef MethodList"); return 0;
        }
        if (type_index > 1u) {
            for (uint64_t position = previous; position < next; position++) {
                uint64_t method = position;
                if (valid & (1u << 5)) {
                    uint64_t row = ptr_start + (position - 1u) * method_ptr_width;
                    method = gak_number(info.table, row, method_ptr_width, 0);
                }
                if (method == 0 || method > rows[6]) {
                    gak_format_fail("invalid PE CLR MethodPtr target"); return 0;
                }
                if (method == (uint64_t)index) {
                    if (owner) {
                        gak_format_fail("duplicate PE CLR MethodDef owner"); return 0;
                    }
                    owner = type_index - 1u;
                }
            }
        }
        previous = next;
    }
    if (!owner) gak_format_fail("PE CLR MethodDef has no owner");
    return owner;
}

void *gak_native_formats_clr_method_signature(const void *value, int64_t index) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return NULL;
    if (!signature) {
        gak_format_fail("PE CLR MethodDef signature is empty"); return NULL;
    }
    return gak_native_formats_clr_blob(value, (int64_t)signature);
}

static GakFormatRange *gak_clr_method_body(const void *value, int64_t index,
                                           uint64_t *max_stack, uint64_t *local_sig_token,
                                           int *more_sections) {
    gak_formats_error = NULL;
    uint64_t rva = 0, impl_flags = 0, flags = 0, name = 0, signature = 0;
    if (!gak_clr_method_fields(value, index, &rva, &impl_flags, &flags, &name, &signature)) return NULL;
    if (!rva || (impl_flags & 3u)) {
        gak_format_fail("PE CLR MethodDef has no IL body"); return NULL;
    }
    GakFormatRange *header = gak_pe_rva(value, rva, 1);
    if (!header) return NULL;
    const GakSourceHead *source = header->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint8_t first = bytes[header->start];
    format_memory -= sizeof(*header);
    free(header);
    uint64_t header_size = 0, code_size = 0;
    if ((first & 3u) == 2u) {
        header_size = 1;
        code_size = first >> 2;
        if (max_stack) *max_stack = 8;
        if (local_sig_token) *local_sig_token = 0;
        if (more_sections) *more_sections = 0;
    } else if ((first & 3u) == 3u) {
        if (rva & 3u) {
            gak_format_fail("unaligned PE CLR fat method header"); return NULL;
        }
        header = gak_pe_rva(value, rva, 12);
        if (!header) return NULL;
        uint64_t start = header->start;
        uint64_t flags_size = gak_number(bytes, start, 2, 0);
        code_size = gak_number(bytes, start + 4u, 4, 0);
        if (max_stack) *max_stack = gak_number(bytes, start + 2u, 2, 0);
        if (local_sig_token) *local_sig_token = gak_number(bytes, start + 8u, 4, 0);
        if (more_sections) *more_sections = (flags_size & 8u) != 0;
        format_memory -= sizeof(*header);
        free(header);
        if ((flags_size >> 12) != 3u) {
            gak_format_fail("unsupported PE CLR fat method header size"); return NULL;
        }
        header_size = 12;
    } else {
        gak_format_fail("invalid PE CLR method header"); return NULL;
    }
    if (!code_size) {
        gak_format_fail("PE CLR method has empty IL body"); return NULL;
    }
    return gak_pe_rva(value, rva + header_size, code_size);
}

void *gak_native_formats_clr_method_il(const void *value, int64_t index) {
    return gak_clr_method_body(value, index, NULL, NULL, NULL);
}

uint64_t gak_native_formats_clr_method_max_stack(const void *value, int64_t index) {
    uint64_t result = 0;
    GakFormatRange *body = gak_clr_method_body(value, index, &result, NULL, NULL);
    if (!body) return 0;
    format_memory -= sizeof(*body);
    free(body);
    return result;
}

uint64_t gak_native_formats_clr_method_local_sig_token(const void *value, int64_t index) {
    uint64_t result = 0;
    GakFormatRange *body = gak_clr_method_body(value, index, NULL, &result, NULL);
    if (!body) return 0;
    format_memory -= sizeof(*body);
    free(body);
    return result;
}

static void gak_clr_release_range(GakFormatRange *range) {
    format_memory -= sizeof(*range);
    free(range);
}

static int gak_clr_method_eh_scan(const void *value, int64_t method_index,
                                  int64_t selected, uint64_t *count, uint64_t fields[6]) {
    int more_sections = 0;
    GakFormatRange *body = gak_clr_method_body(value, method_index, NULL, NULL, &more_sections);
    if (!body) return 0;
    uint64_t code_size = body->end - body->start;
    uint64_t code_rva = body->address;
    gak_clr_release_range(body);
    *count = 0;
    if (!more_sections) {
        if (selected >= 0) { gak_format_fail("PE CLR exception clause index out of range"); return 0; }
        return 1;
    }
    if (code_rva > UINT64_MAX - code_size - 3u) {
        gak_format_fail("PE CLR method section RVA overflow"); return 0;
    }
    uint64_t section_rva = (code_rva + code_size + 3u) & ~UINT64_C(3);
    int found = 0;
    const GakFormat *format = value;
    const GakSourceHead *source = format->source;
    const uint8_t *bytes = source->backing + 8 + source->start;
    for (;;) {
        GakFormatRange *header = gak_pe_rva(value, section_rva, 4);
        if (!header) return 0;
        uint64_t start = header->start;
        uint8_t kind = bytes[start];
        uint64_t size = (kind & 0x40u) ? gak_number(bytes, start + 1u, 3, 0)
                                         : bytes[start + 1u];
        int fat = (kind & 0x40u) != 0;
        int bad_kind = (kind & 0x3fu) != 1u;
        int bad_header = size < 4u ||
                         (size - 4u) % (fat ? 24u : 12u) != 0u ||
                         (!fat && (bytes[start + 2u] || bytes[start + 3u]));
        gak_clr_release_range(header);
        if (bad_kind) {
            gak_format_fail("unsupported PE CLR method section kind"); return 0;
        }
        if (bad_header) {
            gak_format_fail("invalid PE CLR exception section size or header"); return 0;
        }
        GakFormatRange *section = gak_pe_rva(value, section_rva, size);
        if (!section) return 0;
        uint64_t stride = fat ? 24u : 12u;
        for (uint64_t offset = 4; offset < size; offset += stride) {
            uint64_t at = section->start + offset;
            uint64_t item[6];
            if (fat) {
                for (unsigned part = 0; part < 6; part++)
                    item[part] = gak_number(bytes, at + (uint64_t)part * 4u, 4, 0);
            } else {
                item[0] = gak_number(bytes, at, 2, 0);
                item[1] = gak_number(bytes, at + 2u, 2, 0);
                item[2] = bytes[at + 4u];
                item[3] = gak_number(bytes, at + 5u, 2, 0);
                item[4] = bytes[at + 7u];
                item[5] = gak_number(bytes, at + 8u, 4, 0);
            }
            if (!item[2] || !item[4] || item[1] + item[2] > code_size ||
                item[3] + item[4] > code_size ||
                ((item[0] & 7u) == 1u && item[5] >= item[3])) {
                gak_clr_release_range(section);
                gak_format_fail("PE CLR exception clause outside method IL"); return 0;
            }
            if (selected >= 0 && (uint64_t)selected == *count) {
                memcpy(fields, item, sizeof(item));
                found = 1;
            }
            (*count)++;
        }
        gak_clr_release_range(section);
        if (!(kind & 0x80u)) break;
        if (section_rva > UINT64_MAX - size - 3u) {
            gak_format_fail("PE CLR method section RVA overflow"); return 0;
        }
        section_rva = (section_rva + size + 3u) & ~UINT64_C(3);
    }
    if (selected >= 0 && !found) {
        gak_format_fail("PE CLR exception clause index out of range"); return 0;
    }
    return 1;
}

uint64_t gak_native_formats_clr_method_eh_count(const void *value, int64_t method_index) {
    uint64_t count = 0, fields[6] = {0};
    if (!gak_clr_method_eh_scan(value, method_index, -1, &count, fields)) return 0;
    return count;
}

uint64_t gak_native_formats_clr_method_eh_field(const void *value, int64_t method_index,
                                                 int64_t clause_index, const void *field) {
    gak_formats_error = NULL;
    unsigned part;
    if (gak_format_name(field, "flags")) part = 0;
    else if (gak_format_name(field, "try_offset")) part = 1;
    else if (gak_format_name(field, "try_length")) part = 2;
    else if (gak_format_name(field, "handler_offset")) part = 3;
    else if (gak_format_name(field, "handler_length")) part = 4;
    else if (gak_format_name(field, "token_or_filter")) part = 5;
    else { gak_format_fail("unknown PE CLR exception clause field"); return 0; }
    if (clause_index < 0) {
        gak_format_fail("PE CLR exception clause index out of range"); return 0;
    }
    uint64_t count = 0, fields[6] = {0};
    if (!gak_clr_method_eh_scan(value, method_index, clause_index, &count, fields)) return 0;
    return fields[part];
}

typedef struct {
    const uint8_t *data;
    size_t size;
    size_t at;
} GakClrSig;

typedef struct {
    char data[4096];
    size_t size;
} GakClrSigText;

static int gak_clr_sig_append_n(GakClrSigText *out, const char *text, size_t size) {
    if (size > sizeof(out->data) - out->size) {
        gak_format_fail("PE CLR method signature text exceeds 4096 bytes"); return 0;
    }
    memcpy(out->data + out->size, text, size);
    out->size += size;
    return 1;
}

static int gak_clr_sig_append(GakClrSigText *out, const char *text) {
    return gak_clr_sig_append_n(out, text, strlen(text));
}

static int gak_clr_sig_number(GakClrSigText *out, uint32_t number) {
    char text[16];
    int size = snprintf(text, sizeof(text), "%u", number);
    return size > 0 && (size_t)size < sizeof(text) &&
        gak_clr_sig_append_n(out, text, (size_t)size);
}

static int gak_clr_sig_byte(GakClrSig *sig, uint8_t *value) {
    if (sig->at >= sig->size) {
        gak_format_fail("truncated PE CLR method signature"); return 0;
    }
    *value = sig->data[sig->at++];
    return 1;
}

static int gak_clr_sig_compressed(GakClrSig *sig, uint32_t *value, int canonical) {
    uint8_t first, next;
    if (!gak_clr_sig_byte(sig, &first)) return 0;
    unsigned width;
    if (!(first & 0x80)) {
        *value = first; width = 1;
    } else if ((first & 0xc0) == 0x80) {
        if (!gak_clr_sig_byte(sig, &next)) return 0;
        *value = ((uint32_t)(first & 0x3f) << 8) | next; width = 2;
    } else if ((first & 0xe0) == 0xc0) {
        *value = (uint32_t)(first & 0x1f) << 24; width = 4;
        if (!gak_clr_sig_byte(sig, &next)) return 0;
        *value |= (uint32_t)next << 16;
        if (!gak_clr_sig_byte(sig, &next)) return 0;
        *value |= (uint32_t)next << 8;
        if (!gak_clr_sig_byte(sig, &next)) return 0;
        *value |= next;
    } else {
        gak_format_fail("invalid PE CLR compressed signature integer"); return 0;
    }
    if (canonical && ((width == 2 && *value < 128) ||
                      (width == 4 && *value < 0x4000))) {
        gak_format_fail("noncanonical PE CLR compressed signature integer"); return 0;
    }
    return 1;
}

static int gak_clr_sig_signed(GakClrSig *sig, int32_t *value) {
    size_t start = sig->at;
    uint32_t raw;
    if (!gak_clr_sig_compressed(sig, &raw, 0)) return 0;
    unsigned bits = sig->at - start == 1 ? 6u : sig->at - start == 2 ? 13u : 28u;
    *value = (int32_t)(raw >> 1) - ((raw & 1u) ? (int32_t)(1u << bits) : 0);
    if ((bits == 13 && *value >= -64 && *value <= 63) ||
        (bits == 28 && *value >= -8192 && *value <= 8191)) {
        gak_format_fail("noncanonical PE CLR compressed signature integer"); return 0;
    }
    return 1;
}

static int gak_clr_sig_signed_number(GakClrSigText *out, int32_t number) {
    char text[16];
    int size = snprintf(text, sizeof(text), "%d", number);
    return size > 0 && (size_t)size < sizeof(text) &&
        gak_clr_sig_append_n(out, text, (size_t)size);
}

static int gak_clr_sig_token(GakClrSig *sig, GakClrSigText *out) {
    uint32_t coded;
    if (!gak_clr_sig_compressed(sig, &coded, 1)) return 0;
    const char *table;
    switch (coded & 3u) {
        case 0: table = "TypeDef#"; break;
        case 1: table = "TypeRef#"; break;
        case 2: table = "TypeSpec#"; break;
        default: gak_format_fail("invalid PE CLR signature type token"); return 0;
    }
    if (!(coded >> 2)) {
        gak_format_fail("invalid PE CLR signature type token"); return 0;
    }
    return gak_clr_sig_append(out, table) && gak_clr_sig_number(out, coded >> 2);
}

static int gak_clr_sig_method(GakClrSig *, GakClrSigText *, unsigned, int);

static int gak_clr_sig_type(GakClrSig *sig, GakClrSigText *out, unsigned depth,
                             int allow_void, int allow_byref) {
    if (depth > 16) {
        gak_format_fail("PE CLR method signature nesting exceeds 16"); return 0;
    }
    while (sig->at < sig->size &&
           (sig->data[sig->at] == 0x1f || sig->data[sig->at] == 0x20)) {
        uint8_t modifier;
        if (!gak_clr_sig_byte(sig, &modifier) ||
            !gak_clr_sig_append(out, modifier == 0x1f ? "modreq<" : "modopt<") ||
            !gak_clr_sig_token(sig, out) || !gak_clr_sig_append(out, "> ")) return 0;
    }
    uint8_t code;
    if (!gak_clr_sig_byte(sig, &code)) return 0;
    const char *simple = NULL;
    switch (code) {
        case 0x01: if (allow_void) simple = "void"; break;
        case 0x02: simple = "bool"; break;
        case 0x03: simple = "char"; break;
        case 0x04: simple = "i8"; break;
        case 0x05: simple = "u8"; break;
        case 0x06: simple = "i16"; break;
        case 0x07: simple = "u16"; break;
        case 0x08: simple = "i32"; break;
        case 0x09: simple = "u32"; break;
        case 0x0a: simple = "i64"; break;
        case 0x0b: simple = "u64"; break;
        case 0x0c: simple = "f32"; break;
        case 0x0d: simple = "f64"; break;
        case 0x0e: simple = "string"; break;
        case 0x16: if (allow_byref) simple = "typedref"; break;
        case 0x18: simple = "isize"; break;
        case 0x19: simple = "usize"; break;
        case 0x1c: simple = "object"; break;
        default: break;
    }
    if (simple) return gak_clr_sig_append(out, simple);
    if (code == 0x0f || code == 0x10 || code == 0x1d) {
        if (code == 0x10 && !allow_byref) goto unsupported;
        const char *label = code == 0x0f ? "ptr<" :
                            code == 0x10 ? "ref<" : "vector<";
        return gak_clr_sig_append(out, label) &&
            gak_clr_sig_type(sig, out, depth + 1, code == 0x0f, 0) &&
            gak_clr_sig_append(out, ">");
    }
    if (code == 0x11 || code == 0x12) {
        return gak_clr_sig_append(out, code == 0x11 ? "value<" : "class<") &&
            gak_clr_sig_token(sig, out) && gak_clr_sig_append(out, ">");
    }
    if (code == 0x13 || code == 0x1e) {
        uint32_t number;
        return gak_clr_sig_append(out, code == 0x13 ? "T" : "M") &&
            gak_clr_sig_compressed(sig, &number, 1) && gak_clr_sig_number(out, number);
    }
    if (code == 0x14) {
        uint32_t rank, sizes, bounds, ignored;
        if (!gak_clr_sig_append(out, "array<") ||
            !gak_clr_sig_type(sig, out, depth + 1, 0, 0) ||
            !gak_clr_sig_compressed(sig, &rank, 1)) return 0;
        if (rank == 0 || rank > 32) {
            gak_format_fail("invalid PE CLR signature array rank"); return 0;
        }
        if (!gak_clr_sig_compressed(sig, &sizes, 1)) return 0;
        if (sizes > rank) {
            gak_format_fail("invalid PE CLR signature array shape"); return 0;
        }
        if (!gak_clr_sig_append(out, ", sizes=[")) return 0;
        for (uint32_t i = 0; i < sizes; i++) {
            if ((i && !gak_clr_sig_append(out, ", ")) ||
                !gak_clr_sig_compressed(sig, &ignored, 1) ||
                !gak_clr_sig_number(out, ignored)) return 0;
        }
        if (!gak_clr_sig_append(out, "]")) return 0;
        if (!gak_clr_sig_compressed(sig, &bounds, 1)) return 0;
        if (bounds > rank) {
            gak_format_fail("invalid PE CLR signature array shape"); return 0;
        }
        if (!gak_clr_sig_append(out, ", lower=[")) return 0;
        for (uint32_t i = 0; i < bounds; i++) {
            int32_t lower;
            if ((i && !gak_clr_sig_append(out, ", ")) ||
                !gak_clr_sig_signed(sig, &lower) ||
                !gak_clr_sig_signed_number(out, lower)) return 0;
        }
        if (!gak_clr_sig_append(out, "]")) return 0;
        return gak_clr_sig_append(out, ", rank=") &&
            gak_clr_sig_number(out, rank) && gak_clr_sig_append(out, ">");
    }
    if (code == 0x15) {
        uint8_t kind;
        uint32_t count;
        if (!gak_clr_sig_byte(sig, &kind)) return 0;
        if (kind != 0x11 && kind != 0x12) {
            gak_format_fail("invalid PE CLR generic instance kind"); return 0;
        }
        if (!gak_clr_sig_append(out, kind == 0x11 ? "value<" : "class<") ||
            !gak_clr_sig_token(sig, out) ||
            !gak_clr_sig_compressed(sig, &count, 1)) return 0;
        if (count == 0 || count > 64) {
            gak_format_fail("invalid PE CLR generic argument count"); return 0;
        }
        for (uint32_t i = 0; i < count; i++)
            if (!gak_clr_sig_append(out, ", ") ||
                !gak_clr_sig_type(sig, out, depth + 1, 0, 0)) return 0;
        return gak_clr_sig_append(out, ">");
    }
    if (code == 0x1b) return gak_clr_sig_method(sig, out, depth + 1, 1);
unsupported:
    gak_format_fail("unsupported PE CLR method signature element"); return 0;
}

static int gak_clr_sig_method(GakClrSig *sig, GakClrSigText *out,
                               unsigned depth, int fnptr) {
    if (depth > 16) {
        gak_format_fail("PE CLR method signature nesting exceeds 16"); return 0;
    }
    uint8_t flags;
    uint32_t generics = 0, params;
    if (!gak_clr_sig_byte(sig, &flags)) return 0;
    unsigned convention = flags & 0x0f;
    if ((flags & 0x80) || (fnptr ? convention > 5 :
        (convention != 0 && convention != 5)) ||
        ((flags & 0x40) && !(flags & 0x20))) {
        gak_format_fail("invalid PE CLR method calling convention"); return 0;
    }
    if ((flags & 0x10) && !gak_clr_sig_compressed(sig, &generics, 1)) return 0;
    if ((flags & 0x10) && (generics == 0 || generics > 64)) {
        gak_format_fail("invalid PE CLR generic parameter count"); return 0;
    }
    if (!gak_clr_sig_compressed(sig, &params, 1)) return 0;
    if (params > 128) {
        gak_format_fail("PE CLR method parameter count exceeds 128"); return 0;
    }
    GakClrSigText result = {0};
    if (!gak_clr_sig_type(sig, &result, depth + 1, 1, 1)) return 0;
    if ((flags & 0x40) && !gak_clr_sig_append(out, "explicit ")) return 0;
    if ((flags & 0x20) && !gak_clr_sig_append(out, "instance ")) return 0;
    const char *calling = convention == 1 ? "cdecl " :
        convention == 2 ? "stdcall " : convention == 3 ? "thiscall " :
        convention == 4 ? "fastcall " : convention == 5 ? "vararg " : "";
    if (!gak_clr_sig_append(out, calling)) return 0;
    if (fnptr && !gak_clr_sig_append(out, "fn")) return 0;
    if (generics) {
        if (!gak_clr_sig_append(out, "generic<M0")) return 0;
        for (uint32_t i = 1; i < generics; i++)
            if (!gak_clr_sig_append(out, ", M") || !gak_clr_sig_number(out, i)) return 0;
        if (!gak_clr_sig_append(out, ">")) return 0;
    }
    if (!gak_clr_sig_append(out, "(")) return 0;
    int sentinel = 0;
    for (uint32_t i = 0; i < params; i++) {
        if (sig->at < sig->size && sig->data[sig->at] == 0x41) {
            if (!fnptr || (convention != 1 && convention != 5) || sentinel) {
                gak_format_fail("invalid PE CLR signature sentinel"); return 0;
            }
            sig->at++;
            if (i && !gak_clr_sig_append(out, ", ")) return 0;
            if (!gak_clr_sig_append(out, "..., ")) return 0;
            sentinel = 1;
        } else if (i && !gak_clr_sig_append(out, ", ")) return 0;
        if (!gak_clr_sig_type(sig, out, depth + 1, 0, 1)) return 0;
    }
    return gak_clr_sig_append(out, ") -> ") &&
        gak_clr_sig_append_n(out, result.data, result.size);
}

static void gak_clr_sig_release_box(void *box) {
    if (!box) return;
    uint64_t size;
    memcpy(&size, box, sizeof(size));
    format_memory -= (size_t)size + 8u;
    free(box);
}

static int gak_clr_type_ref_full_name_at(const void *value, int64_t row,
                                         GakClrSigText *out, int64_t *seen,
                                         unsigned depth) {
    for (unsigned i = 0; i < depth; i++) {
        if (seen[i] == row) {
            gak_format_fail("PE CLR TypeRef resolution cycle"); return 0;
        }
    }
    if (depth == 32) {
        gak_format_fail("PE CLR TypeRef nesting exceeds 32"); return 0;
    }
    seen[depth] = row;
    uint64_t name = 0, namespace = 0, scope = 0;
    if (!gak_clr_type_ref_fields(value, row, &name, &namespace, &scope)) return 0;
    if ((scope & 3u) == 3u) {
        if ((scope >> 2) == 0) {
            gak_format_fail("PE CLR TypeRef scope is invalid"); return 0;
        }
        if (!gak_clr_type_ref_full_name_at(value, (int64_t)(scope >> 2), out,
                                            seen, depth + 1) ||
            !gak_clr_sig_append(out, "/")) return 0;
    }
    void *name_box = gak_native_formats_clr_string(value, (int64_t)name);
    if (!name_box) return 0;
    void *namespace_box = gak_native_formats_clr_string(value, (int64_t)namespace);
    if (!namespace_box) { gak_clr_sig_release_box(name_box); return 0; }
    uint64_t name_size, namespace_size;
    memcpy(&name_size, name_box, sizeof(name_size));
    memcpy(&namespace_size, namespace_box, sizeof(namespace_size));
    int ok = (namespace_size == 0 ||
              (gak_clr_sig_append_n(out, (const char *)namespace_box + 8,
                                    (size_t)namespace_size) &&
               gak_clr_sig_append(out, "."))) &&
             gak_clr_sig_append_n(out, (const char *)name_box + 8, (size_t)name_size);
    gak_clr_sig_release_box(namespace_box);
    gak_clr_sig_release_box(name_box);
    return ok;
}

void *gak_native_formats_clr_type_ref_full_name(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakClrSigText out = {0};
    int64_t seen[32] = {0};
    if (!gak_clr_type_ref_full_name_at(value, index, &out, seen, 0)) return NULL;
    return gak_format_box(out.data, out.size);
}

static int gak_clr_sig_resolve_type(const void *value, unsigned table,
                                    int64_t row, GakClrSigText *out) {
    if (table == 1) {
        void *full = gak_native_formats_clr_type_ref_full_name(value, row);
        if (!full) return 0;
        uint64_t size;
        memcpy(&size, full, sizeof(size));
        int ok = gak_clr_sig_append_n(out, (const char *)full + 8, (size_t)size);
        gak_clr_sig_release_box(full);
        return ok;
    }
    void *name = gak_native_formats_clr_type_text(value, row, 0);
    if (!name) return 0;
    void *namespace = gak_native_formats_clr_type_text(value, row, 1);
    if (!namespace) { gak_clr_sig_release_box(name); return 0; }
    uint64_t name_size, namespace_size;
    memcpy(&name_size, name, sizeof(name_size));
    memcpy(&namespace_size, namespace, sizeof(namespace_size));
    int ok = (namespace_size == 0 ||
              (gak_clr_sig_append_n(out, (const char *)namespace + 8, (size_t)namespace_size) &&
               gak_clr_sig_append(out, "."))) &&
             gak_clr_sig_append_n(out, (const char *)name + 8, (size_t)name_size);
    gak_clr_sig_release_box(namespace);
    gak_clr_sig_release_box(name);
    return ok;
}

static int gak_clr_sig_resolve_types(const void *value, GakClrSigText *out) {
    GakClrSigText resolved = {0};
    for (size_t at = 0; at < out->size;) {
        unsigned table = 0;
        size_t prefix = 0;
        if (out->size - at >= 8 && !memcmp(out->data + at, "TypeDef#", 8)) {
            table = 2; prefix = 8;
        } else if (out->size - at >= 8 && !memcmp(out->data + at, "TypeRef#", 8)) {
            table = 1; prefix = 8;
        }
        if (table && at + prefix < out->size &&
            out->data[at + prefix] >= '0' && out->data[at + prefix] <= '9') {
            uint64_t row = 0;
            size_t cursor = at + prefix;
            while (cursor < out->size && out->data[cursor] >= '0' &&
                   out->data[cursor] <= '9') {
                row = row * 10u + (unsigned)(out->data[cursor] - '0');
                if (row > INT64_MAX) {
                    gak_format_fail("PE CLR signature type index out of range"); return 0;
                }
                cursor++;
            }
            if (!gak_clr_sig_resolve_type(value, table, (int64_t)row, &resolved)) return 0;
            at = cursor;
        } else {
            if (!gak_clr_sig_append_n(&resolved, out->data + at, 1)) return 0;
            at++;
        }
    }
    *out = resolved;
    return 1;
}

void *gak_native_formats_clr_method_signature_text(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakFormatRange *range = gak_native_formats_clr_method_signature(value, index);
    if (!range) return NULL;
    size_t size = (size_t)(range->end - range->start);
    const GakSourceHead *source = range->source;
    const uint8_t *data = source->backing + 8 + source->start + range->start;
    format_memory -= sizeof(*range);
    free(range);
    if (size > 16u * 1024u) {
        gak_format_fail("PE CLR method signature exceeds 16 KiB"); return NULL;
    }
    GakClrSig sig = {data, size, 0};
    GakClrSigText out = {0};
    if (!gak_clr_sig_method(&sig, &out, 0, 0)) return NULL;
    if (sig.at != sig.size) {
        gak_format_fail("trailing PE CLR method signature bytes"); return NULL;
    }
    if (!gak_clr_sig_resolve_types(value, &out)) return NULL;
    return gak_format_box(out.data, out.size);
}

uint64_t gak_native_formats_clr_stream_number(const void *value, int64_t index,
                                                int64_t part) {
    gak_formats_error = NULL;
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_stream_select(value, index, &info)) return 0;
    return part == 0 ? info.rva : info.size;
}

uint64_t gak_native_formats_clr_table_number(const void *value, int64_t index,
                                               int64_t part) {
    gak_formats_error = NULL;
    if (!value) { gak_format_fail("invalid Format"); return 0; }
    if (index < 0 || index >= 64) {
        gak_format_fail("PE CLR table index out of range"); return 0;
    }
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_metadata_scan(value, -1, &info)) return 0;
    if (!info.table) {
        gak_format_fail("PE CLR metadata has no table stream"); return 0;
    }
    if (info.table_size < 24) {
        gak_format_fail("PE CLR table stream is shorter than its header"); return 0;
    }
    uint64_t valid = gak_number(info.table, 8, 8, 0);
    unsigned count = 0;
    for (unsigned bit = 0; bit < 64; bit++) count += (unsigned)((valid >> bit) & 1u);
    if ((uint64_t)count * 4u > info.table_size - 24u) {
        gak_format_fail("truncated PE CLR table row counts"); return 0;
    }
    uint64_t selected = 1ull << (unsigned)index;
    if (!(valid & selected)) return 0;
    if (part == 1) return 1;
    unsigned preceding = 0;
    for (unsigned bit = 0; bit < (unsigned)index; bit++)
        preceding += (unsigned)((valid >> bit) & 1u);
    return gak_number(info.table, 24u + (uint64_t)preceding * 4u, 4, 0);
}

uint64_t gak_native_formats_clr_table_named(const void *value, const void *name,
                                              int64_t part) {
    gak_formats_error = NULL;
    if (!name) { gak_format_fail("PE CLR table name must be str"); return 0; }
    static const char *const names[56] = {
        [0] = "Module", [1] = "TypeRef", [2] = "TypeDef", [3] = "FieldPtr",
        [4] = "Field", [5] = "MethodPtr", [6] = "MethodDef", [7] = "ParamPtr",
        [8] = "Param", [9] = "InterfaceImpl", [10] = "MemberRef",
        [11] = "Constant", [12] = "CustomAttribute", [13] = "FieldMarshal",
        [14] = "DeclSecurity", [15] = "ClassLayout", [16] = "FieldLayout",
        [17] = "StandAloneSig", [18] = "EventMap", [19] = "EventPtr",
        [20] = "Event", [21] = "PropertyMap", [22] = "PropertyPtr",
        [23] = "Property", [24] = "MethodSemantics", [25] = "MethodImpl",
        [26] = "ModuleRef", [27] = "TypeSpec", [28] = "ImplMap",
        [29] = "FieldRva", [30] = "EncLog", [31] = "EncMap",
        [32] = "Assembly", [33] = "AssemblyProcessor", [34] = "AssemblyOS",
        [35] = "AssemblyRef", [36] = "AssemblyRefProcessor",
        [37] = "AssemblyRefOS", [38] = "File", [39] = "ExportedType",
        [40] = "ManifestResource", [41] = "NestedClass", [42] = "GenericParam",
        [43] = "MethodSpec", [44] = "GenericParamConstraint",
        [48] = "Document", [49] = "MethodDebugInformation",
        [50] = "LocalScope", [51] = "LocalVariable", [52] = "LocalConstant",
        [53] = "ImportScope", [54] = "StateMachineMethod",
        [55] = "CustomDebugInformation",
    };
    for (int64_t index = 0; index < 56; index++) {
        if (names[index] && gak_format_name(name, names[index]))
            return gak_native_formats_clr_table_number(value, index, part);
    }
    gak_format_fail("unknown PE CLR table name");
    return 0;
}

void *gak_native_formats_clr_stream_data(const void *value, int64_t index) {
    gak_formats_error = NULL;
    GakClrMetadataInfo info = {0};
    if (!gak_pe_clr_stream_select(value, index, &info)) return NULL;
    if (!info.size) { gak_format_fail("PE CLR stream is empty"); return NULL; }
    return gak_pe_rva(value, info.rva, info.size);
}

const void *gak_native_formats_signal(const void *value, const void *name) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || !name) { gak_format_fail("invalid format signal"); return NULL; }
    if (gak_format_name(name, "pe.dll") ||
        gak_format_name(name, "pe.large_address_aware") ||
        gak_format_name(name, "pe.relocations_stripped")) {
        if (format->kind != 1) return &text_not_applicable;
        const GakSourceHead *source = format->source;
        const uint8_t *bytes = source->backing + 8 + source->start;
        uint64_t flags = gak_number(bytes, format->machine_at + 18, 2, 0);
        uint64_t mask = gak_format_name(name, "pe.dll") ? 0x2000u :
                        gak_format_name(name, "pe.large_address_aware") ? 0x0020u : 0x0001u;
        return gak_format_status((flags & mask) != 0);
    }
    if (gak_format_name(name, "pe.high_entropy_va") ||
        gak_format_name(name, "pe.dynamic_base") ||
        gak_format_name(name, "pe.nx_compat") ||
        gak_format_name(name, "pe.guard_cf")) {
        if (format->kind != 1 ||
            (format->bits == 32 && gak_format_name(name, "pe.high_entropy_va")))
            return &text_not_applicable;
        if (!format->dll_available) return &text_unknown;
        uint64_t mask = gak_format_name(name, "pe.high_entropy_va") ? 0x0020u :
                        gak_format_name(name, "pe.dynamic_base") ? 0x0040u :
                        gak_format_name(name, "pe.nx_compat") ? 0x0100u : 0x4000u;
        return gak_format_status((format->dll_characteristics & mask) != 0);
    }
    if (gak_format_name(name, "pe.section_wx")) {
        return format->kind == 1 ? gak_format_status(format->section_wx != 0) :
                                   (const void *)&text_not_applicable;
    }
    if (gak_format_name(name, "pe.tls_directory") ||
        gak_format_name(name, "pe.resource_directory") ||
        gak_format_name(name, "pe.clr_directory")) {
        unsigned index = gak_format_name(name, "pe.tls_directory") ? 9u :
                         gak_format_name(name, "pe.resource_directory") ? 2u : 14u;
        int status = gak_pe_directory_status(format, index, NULL, NULL);
        return status == -1 ? (const void *)&text_not_applicable :
               status == 2 ? (const void *)&text_unknown : gak_format_status(status == 1);
    }
    if (gak_format_name(name, "elf.et_dyn")) {
        if (format->kind == 1) return &text_not_applicable;
        if (format->file_type == 3) return &text_present;
        if (format->file_type == 2) return &text_absent;
        return &text_unknown;
    }
    if (gak_format_name(name, "elf.gnu_stack_nx")) {
        if (format->kind == 1) return &text_not_applicable;
        if (!format->stack_available) return &text_unknown;
        return gak_format_status((format->stack_flags & 1u) == 0);
    }
    if (gak_format_name(name, "elf.gnu_relro")) {
        if (format->kind == 1) return &text_not_applicable;
        if (!format->program_headers_present) return &text_unknown;
        return gak_format_status(format->relro_segment != 0);
    }
    if (gak_format_name(name, "elf.bind_now")) {
        return format->kind == 1 ? (const void *)&text_not_applicable :
                                   gak_bind_now_status(format);
    }
    if (gak_format_name(name, "elf.relro_now")) {
        if (format->kind == 1) return &text_not_applicable;
        if (!format->program_headers_present) return &text_unknown;
        if (!format->relro_segment) return &text_absent;
        return gak_bind_now_status(format);
    }
    if (gak_format_name(name, "elf.load_rwx")) {
        if (format->kind == 1) return &text_not_applicable;
        if (!format->program_headers_present || !format->load_count) return &text_unknown;
        return gak_format_status(format->load_rwx != 0);
    }
    gak_format_fail("unknown format signal");
    return NULL;
}

/* Optional evidence for audit.signal; an unavailable field is not an error. */
void *gak_native_formats_signal_field(const void *value, const void *name) {
    const GakFormat *format = value;
    gak_formats_error = NULL;
    if (!format || !name) { gak_format_fail("invalid format signal"); return NULL; }
    uint64_t offset = 0, width = 0, number = 0;
    if (gak_format_name(name, "pe.dll") ||
        gak_format_name(name, "pe.large_address_aware") ||
        gak_format_name(name, "pe.relocations_stripped")) {
        if (format->kind != 1) return NULL;
        offset = format->machine_at + 18; width = 2;
        const GakSourceHead *source = format->source;
        number = gak_number(source->backing + 8 + source->start, offset, 2, 0);
    } else if (gak_format_name(name, "pe.high_entropy_va") ||
        gak_format_name(name, "pe.dynamic_base") ||
        gak_format_name(name, "pe.nx_compat") ||
        gak_format_name(name, "pe.guard_cf")) {
        if (!format->dll_available) return NULL;
        offset = format->dll_at; width = 2; number = format->dll_characteristics;
    } else if (gak_format_name(name, "pe.section_wx")) {
        if (format->kind != 1 || !format->section_wx) return NULL;
        const GakSourceHead *source = format->source;
        const uint8_t *bytes = source->backing + 8 + source->start;
        for (uint64_t index = 0; index < format->sections; index++) {
            uint64_t at = format->section_table + index * format->section_stride + 36;
            uint64_t flags = gak_number(bytes, at, 4, 0);
            if ((flags & 0xa0000000u) == 0xa0000000u) {
                offset = at; width = 4; number = flags; break;
            }
        }
        if (!width) return NULL;
    } else if (gak_format_name(name, "pe.tls_directory") ||
               gak_format_name(name, "pe.resource_directory") ||
               gak_format_name(name, "pe.clr_directory")) {
        unsigned index = gak_format_name(name, "pe.tls_directory") ? 9u :
                         gak_format_name(name, "pe.resource_directory") ? 2u : 14u;
        if (gak_pe_directory_status(format, index, &offset, &number) != 1) return NULL;
        width = 4;
    } else if (gak_format_name(name, "elf.et_dyn")) {
        if (format->kind != 2) return NULL;
        offset = 16; width = 2; number = format->file_type;
    } else if (gak_format_name(name, "elf.gnu_stack_nx")) {
        if (!format->stack_available) return NULL;
        offset = format->stack_flags_at; width = 4; number = format->stack_flags;
    } else if (gak_format_name(name, "elf.bind_now")) {
        if (!format->bind_now_field_available) return NULL;
        offset = format->bind_now_field_at;
        width = format->bits / 8;
        number = format->bind_now_field_value;
    } else {
        return NULL;
    }
    const void *decoder = width == 2 ?
        (format->big_endian ? (const void *)&text_u16be : (const void *)&text_u16le) :
        width == 4 ? (format->big_endian ? (const void *)&text_u32be : (const void *)&text_u32le) :
                     (format->big_endian ? (const void *)&text_u64be : (const void *)&text_u64le);
    if (format_memory > 64u * 1024u * 1024u - sizeof(GakNumericField)) {
        gak_format_fail("format memory limit"); return NULL;
    }
    GakNumericField *field = malloc(sizeof(*field));
    if (!field) { gak_format_fail("native allocation failed"); return NULL; }
    *field = (GakNumericField){format->source, offset, width, number, decoder};
    format_memory += sizeof(*field);
    return field;
}

typedef struct {
    uint64_t payload_start, payload_end;
    uint64_t first, second, third, fourth;
    uint8_t source[16], destination[16];
} GakPacketInfo;

static int gak_packet_parse(const void *source_pointer, uint64_t kind, GakPacketInfo *info) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    memset(info, 0, sizeof(*info));
    if (kind == 0) {
        if (length < 14) { gak_format_fail("truncated Ethernet header"); return 0; }
        uint16_t ether_type = ((uint16_t)bytes[12] << 8) | bytes[13];
        uint64_t start = 14;
        unsigned tags = 0;
        while (ether_type == 0x8100 || ether_type == 0x88a8 || ether_type == 0x9100) {
            if (tags >= 4) { gak_format_fail("Ethernet exceeds four VLAN tags"); return 0; }
            if (length - start < 4) { gak_format_fail("truncated Ethernet VLAN tag"); return 0; }
            ether_type = ((uint16_t)bytes[start + 2] << 8) | bytes[start + 3];
            start += 4;
            tags++;
        }
        if (ether_type < 0x0600) { gak_format_fail("Ethernet II EtherType required"); return 0; }
        info->first = ether_type;
        info->payload_start = start;
        info->payload_end = length;
    } else if (kind == 1) {
        if (length < 20) { gak_format_fail("truncated IPv4 header"); return 0; }
        if (bytes[0] >> 4 != 4) { gak_format_fail("not an IPv4 packet"); return 0; }
        uint64_t header_size = (bytes[0] & 15u) * 4u;
        if (header_size < 20 || header_size > length) {
            gak_format_fail("invalid IPv4 header length"); return 0;
        }
        uint64_t total_size = ((uint16_t)bytes[2] << 8) | bytes[3];
        if (total_size < header_size || total_size > length) {
            gak_format_fail("IPv4 total length outside captured Source"); return 0;
        }
        uint16_t fragment = ((uint16_t)bytes[6] << 8) | bytes[7];
        info->first = bytes[9];
        info->second = (fragment & 0x1fffu) * 8u;
        info->third = (fragment & 0x2000u) != 0;
        memcpy(info->source, bytes + 12, 4);
        memcpy(info->destination, bytes + 16, 4);
        info->payload_start = header_size;
        info->payload_end = total_size;
    } else if (kind == 4) {
        if (length < 40) { gak_format_fail("truncated IPv6 header"); return 0; }
        if (bytes[0] >> 4 != 6) { gak_format_fail("not an IPv6 packet"); return 0; }
        uint64_t payload_size = ((uint16_t)bytes[4] << 8) | bytes[5];
        uint64_t total_size = 40 + payload_size;
        if (total_size > length) {
            gak_format_fail("IPv6 payload length outside captured Source"); return 0;
        }
        if (payload_size == 0 && bytes[6] == 0) {
            gak_format_fail("IPv6 jumbograms are not supported"); return 0;
        }
        uint8_t next_header = bytes[6];
        uint64_t start = 40;
        unsigned count = 0;
        while (next_header == 0 || next_header == 43 || next_header == 44 ||
               next_header == 51 || next_header == 60) {
            if (count == 16) {
                gak_format_fail("IPv6 exceeds sixteen extension headers"); return 0;
            }
            if (total_size - start < 2) {
                gak_format_fail("truncated IPv6 extension header"); return 0;
            }
            uint64_t size = next_header == 44 ? 8 : next_header == 51 ?
                ((uint64_t)bytes[start + 1] + 2) * 4 :
                ((uint64_t)bytes[start + 1] + 1) * 8;
            if (size < 8 || (next_header == 51 && (size < 16 || size % 8 != 0)) ||
                size > total_size - start) {
                gak_format_fail("IPv6 extension length outside declared payload"); return 0;
            }
            if (next_header == 44) {
                uint16_t fragment = ((uint16_t)bytes[start + 2] << 8) | bytes[start + 3];
                info->second = fragment & 0xfff8u;
                info->third = (fragment & 1u) != 0;
            }
            next_header = bytes[start];
            start += size;
            count++;
            if (info->second != 0) break;
        }
        info->first = next_header;
        info->fourth = bytes[7];
        memcpy(info->source, bytes + 8, 16);
        memcpy(info->destination, bytes + 24, 16);
        info->payload_start = start;
        info->payload_end = total_size;
    } else if (kind == 2) {
        if (length < 20) { gak_format_fail("truncated TCP header"); return 0; }
        uint64_t header_size = (bytes[12] >> 4) * 4u;
        if (header_size < 20 || header_size > length) {
            gak_format_fail("invalid TCP header length"); return 0;
        }
        info->first = ((uint16_t)bytes[0] << 8) | bytes[1];
        info->second = ((uint16_t)bytes[2] << 8) | bytes[3];
        info->third = bytes[13];
        info->payload_start = header_size;
        info->payload_end = length;
    } else if (kind == 3) {
        if (length < 8) { gak_format_fail("truncated UDP header"); return 0; }
        uint64_t declared = ((uint16_t)bytes[4] << 8) | bytes[5];
        if (declared < 8 || declared > length) {
            gak_format_fail("UDP length outside captured Source"); return 0;
        }
        info->first = ((uint16_t)bytes[0] << 8) | bytes[1];
        info->second = ((uint16_t)bytes[2] << 8) | bytes[3];
        info->payload_start = 8;
        info->payload_end = declared;
    } else {
        gak_format_fail("unknown packet format"); return 0;
    }
    return 1;
}

uint64_t gak_native_formats_packet_number(const void *source, uint64_t kind, uint64_t part) {
    GakPacketInfo info;
    if (!gak_packet_parse(source, kind, &info)) return 0;
    return part == 0 ? info.first : part == 1 ? info.second : part == 2 ? info.third : info.fourth;
}

void *gak_native_formats_packet_text(const void *source, uint64_t part, uint64_t kind) {
    GakPacketInfo info;
    if (!gak_packet_parse(source, kind, &info)) return NULL;
    const uint8_t *address = part ? info.destination : info.source;
    char text[40];
    int size;
    if (kind == 4) {
        size = snprintf(text, sizeof(text),
            "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
            address[0], address[1], address[2], address[3], address[4], address[5],
            address[6], address[7], address[8], address[9], address[10], address[11],
            address[12], address[13], address[14], address[15]);
    } else {
        size = snprintf(text, sizeof(text), "%u.%u.%u.%u",
                        address[0], address[1], address[2], address[3]);
    }
    if (size < 0 || size >= (int)sizeof(text)) {
        gak_format_fail("invalid IP address"); return NULL;
    }
    return gak_format_box(text, (size_t)size);
}

void *gak_native_formats_packet_payload(const void *source, uint64_t kind) {
    GakPacketInfo info;
    if (!gak_packet_parse(source, kind, &info)) return NULL;
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, info.payload_start, info.payload_end, 0, 0);
}

typedef struct {
    uint64_t id, flags, questions, answers;
    uint64_t kind, class, ttl, data_start, data_end;
    char name[1024];
} GakDnsInfo;

static uint16_t gak_wire_u16(const uint8_t *bytes, uint64_t at) {
    return ((uint16_t)bytes[at] << 8) | bytes[at + 1];
}

static int gak_dns_name(const uint8_t *bytes, uint64_t length,
                        uint64_t *offset, char output[1024]) {
    uint64_t cursor = *offset, expanded = 1, used = 0;
    unsigned jumps = 0;
    int jumped = 0;
    for (;;) {
        if (cursor >= length) { gak_format_fail("truncated DNS name"); return 0; }
        uint8_t size = bytes[cursor];
        if ((size & 0xc0u) == 0xc0u) {
            if (length - cursor < 2) {
                gak_format_fail("truncated DNS compression pointer"); return 0;
            }
            uint64_t target = ((uint64_t)(size & 0x3fu) << 8) | bytes[cursor + 1];
            if (target >= cursor || jumps == 32) {
                gak_format_fail("invalid DNS compression pointer"); return 0;
            }
            if (!jumped) { *offset = cursor + 2; jumped = 1; }
            cursor = target;
            jumps++;
            continue;
        }
        if (size & 0xc0u) { gak_format_fail("invalid DNS label length"); return 0; }
        if (size == 0) {
            if (!jumped) *offset = cursor + 1;
            if (used == 0) output[used++] = '.';
            output[used] = 0;
            return 1;
        }
        if ((uint64_t)size > length - cursor - 1) {
            gak_format_fail("truncated DNS name"); return 0;
        }
        expanded += size + 1;
        if (expanded > 255) { gak_format_fail("DNS name exceeds 255 bytes"); return 0; }
        if (used) {
            if (used + 2 > 1024) { gak_format_fail("DNS name exceeds text limit"); return 0; }
            output[used++] = '.';
        }
        for (uint64_t index = 0; index < size; index++) {
            uint8_t byte = bytes[cursor + 1 + index];
            if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
                (byte >= '0' && byte <= '9') || byte == '-' || byte == '_') {
                if (used + 2 > 1024) { gak_format_fail("DNS name exceeds text limit"); return 0; }
                output[used++] = (char)byte;
            } else {
                if (used + 5 > 1024) { gak_format_fail("DNS name exceeds text limit"); return 0; }
                snprintf(output + used, 5, "\\x%02x", byte);
                used += 4;
            }
        }
        cursor += 1 + size;
    }
}

static int gak_dns_parse(const void *source_pointer, uint64_t selected,
                         int64_t index, GakDnsInfo *info) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    uint64_t length = source->end - source->start;
    if (length < 12) { gak_format_fail("truncated DNS header"); return 0; }
    if (length > 65535) { gak_format_fail("DNS message exceeds 65535 bytes"); return 0; }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t counts[4] = {gak_wire_u16(bytes, 4), gak_wire_u16(bytes, 6),
                          gak_wire_u16(bytes, 8), gak_wire_u16(bytes, 10)};
    if (counts[0] + counts[1] + counts[2] + counts[3] > 4096) {
        gak_format_fail("DNS exceeds 4096 records"); return 0;
    }
    memset(info, 0, sizeof(*info));
    info->id = gak_wire_u16(bytes, 0);
    info->flags = gak_wire_u16(bytes, 2);
    info->questions = counts[0];
    info->answers = counts[1];
    uint64_t offset = 12;
    int found = 0;
    for (uint64_t item = 0; item < counts[0]; item++) {
        char name[1024];
        if (!gak_dns_name(bytes, length, &offset, name)) return 0;
        if (length - offset < 4) { gak_format_fail("truncated DNS question"); return 0; }
        if (selected == 1 && index >= 0 && item == (uint64_t)index) {
            memcpy(info->name, name, strlen(name) + 1);
            info->kind = gak_wire_u16(bytes, offset);
            info->class = gak_wire_u16(bytes, offset + 2);
            found = 1;
        }
        offset += 4;
    }
    uint64_t record_count = counts[1] + counts[2] + counts[3];
    for (uint64_t item = 0; item < record_count; item++) {
        char name[1024];
        if (!gak_dns_name(bytes, length, &offset, name)) return 0;
        if (length - offset < 10) {
            gak_format_fail("truncated DNS resource record"); return 0;
        }
        uint64_t kind = gak_wire_u16(bytes, offset);
        uint64_t class = gak_wire_u16(bytes, offset + 2);
        uint64_t ttl = ((uint32_t)bytes[offset + 4] << 24) |
                       ((uint32_t)bytes[offset + 5] << 16) |
                       ((uint32_t)bytes[offset + 6] << 8) | bytes[offset + 7];
        uint64_t size = gak_wire_u16(bytes, offset + 8);
        offset += 10;
        if (size > length - offset) {
            gak_format_fail("DNS resource data outside captured Source"); return 0;
        }
        if (selected == 2 && item < counts[1] && index >= 0 && item == (uint64_t)index) {
            memcpy(info->name, name, strlen(name) + 1);
            info->kind = kind;
            info->class = class;
            info->ttl = ttl;
            info->data_start = offset;
            info->data_end = offset + size;
            found = 1;
        }
        offset += size;
    }
    if (selected && !found) { gak_format_fail("DNS record index out of range"); return 0; }
    return 1;
}

uint64_t gak_native_formats_dns_number(const void *source, int64_t index, uint64_t part) {
    GakDnsInfo info;
    uint64_t selected = part >= 6 ? 2 : part >= 4 ? 1 : 0;
    if (!gak_dns_parse(source, selected, index, &info)) return 0;
    switch (part) {
        case 0: return info.id;
        case 1: return info.flags;
        case 2: return info.questions;
        case 3: return info.answers;
        case 4: case 6: return info.kind;
        case 5: case 7: return info.class;
        default: return info.ttl;
    }
}

void *gak_native_formats_dns_text(const void *source, int64_t index, uint64_t selected) {
    GakDnsInfo info;
    if (!gak_dns_parse(source, selected, index, &info)) return NULL;
    return gak_format_box(info.name, strlen(info.name));
}

void *gak_native_formats_dns_data(const void *source, int64_t index) {
    GakDnsInfo info;
    if (!gak_dns_parse(source, 2, index, &info)) return NULL;
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, info.data_start, info.data_end, 0, 0);
}

typedef struct {
    uint64_t record_version, legacy_version, cipher_count, extension_count, alpn_count;
    uint64_t cipher, extension_type, extension_start, extension_end;
    char server_name[256], alpn_name[1024];
} GakTlsHello;

static int gak_tls_hello_parse(const void *source_pointer, uint64_t selected,
                               int64_t index, GakTlsHello *info) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    uint64_t length = source->end - source->start;
    if (length < 9) { gak_format_fail("truncated TLS record or handshake"); return 0; }
    const uint8_t *bytes = source->backing + 8 + source->start;
    if (bytes[0] != 22) { gak_format_fail("TLS record is not a handshake"); return 0; }
    uint64_t record_size = gak_wire_u16(bytes, 3);
    if (record_size > 16384 || record_size > length - 5) {
        gak_format_fail("TLS record length outside captured Source"); return 0;
    }
    if (bytes[5] != 1) { gak_format_fail("TLS handshake is not ClientHello"); return 0; }
    uint64_t hello_size = ((uint64_t)bytes[6] << 16) |
                          ((uint64_t)bytes[7] << 8) | bytes[8];
    if (record_size < 4 || hello_size > record_size - 4) {
        gak_format_fail("TLS ClientHello spans records or is truncated"); return 0;
    }
    uint64_t end = 9 + hello_size, offset = 9;
    if (end - offset < 35) { gak_format_fail("truncated TLS ClientHello"); return 0; }
    memset(info, 0, sizeof(*info));
    info->record_version = gak_wire_u16(bytes, 1);
    info->legacy_version = gak_wire_u16(bytes, offset);
    offset += 34;
    uint64_t session_size = bytes[offset++];
    if (session_size > 32 || end - offset < session_size + 2) {
        gak_format_fail("invalid TLS session ID length"); return 0;
    }
    offset += session_size;
    uint64_t cipher_bytes = gak_wire_u16(bytes, offset);
    offset += 2;
    if (cipher_bytes == 0 || (cipher_bytes & 1) || end - offset < cipher_bytes + 1) {
        gak_format_fail("invalid TLS cipher suite length"); return 0;
    }
    info->cipher_count = cipher_bytes / 2;
    if (selected == 1 && index >= 0 && (uint64_t)index < info->cipher_count)
        info->cipher = gak_wire_u16(bytes, offset + (uint64_t)index * 2);
    offset += cipher_bytes;
    uint64_t compression_size = bytes[offset++];
    if (compression_size == 0 || end - offset < compression_size) {
        gak_format_fail("invalid TLS compression methods length"); return 0;
    }
    offset += compression_size;
    int seen_sni = 0, seen_alpn = 0;
    if (offset < end) {
        if (end - offset < 2) { gak_format_fail("truncated TLS extension list"); return 0; }
        uint64_t extension_bytes = gak_wire_u16(bytes, offset);
        offset += 2;
        if (extension_bytes != end - offset) {
            gak_format_fail("invalid TLS extension list length"); return 0;
        }
        while (offset < end) {
            if (end - offset < 4) { gak_format_fail("truncated TLS extension"); return 0; }
            uint64_t kind = gak_wire_u16(bytes, offset);
            uint64_t size = gak_wire_u16(bytes, offset + 2);
            offset += 4;
            if (size > end - offset) {
                gak_format_fail("TLS extension data outside ClientHello"); return 0;
            }
            if (info->extension_count == 512) {
                gak_format_fail("TLS ClientHello exceeds 512 extensions"); return 0;
            }
            if (selected == 2 && index >= 0 && (uint64_t)index == info->extension_count) {
                info->extension_type = kind;
                info->extension_start = offset;
                info->extension_end = offset + size;
            }
            info->extension_count++;
            if (kind == 0) {
                if (seen_sni++) { gak_format_fail("duplicate TLS server_name extension"); return 0; }
                if (size < 2) { gak_format_fail("truncated TLS server_name list"); return 0; }
                uint64_t list_size = gak_wire_u16(bytes, offset);
                if (list_size == 0 || list_size != size - 2) {
                    gak_format_fail("invalid TLS server_name list length"); return 0;
                }
                uint64_t position = offset + 2, list_end = offset + size;
                while (position < list_end) {
                    if (list_end - position < 3) {
                        gak_format_fail("truncated TLS server_name"); return 0;
                    }
                    uint64_t name_type = bytes[position];
                    uint64_t name_size = gak_wire_u16(bytes, position + 1);
                    position += 3;
                    if (name_size > list_end - position) {
                        gak_format_fail("truncated TLS server_name"); return 0;
                    }
                    if (name_type == 0) {
                        if (info->server_name[0] || name_size == 0 || name_size > 255) {
                            gak_format_fail("invalid TLS host_name"); return 0;
                        }
                        for (uint64_t i = 0; i < name_size; i++) {
                            uint8_t byte = bytes[position + i];
                            if (!((byte >= 'a' && byte <= 'z') ||
                                  (byte >= 'A' && byte <= 'Z') ||
                                  (byte >= '0' && byte <= '9') ||
                                  byte == '-' || byte == '.')) {
                                gak_format_fail("invalid TLS host_name"); return 0;
                            }
                        }
                        memcpy(info->server_name, bytes + position, name_size);
                        info->server_name[name_size] = 0;
                    }
                    position += name_size;
                }
            } else if (kind == 16) {
                if (seen_alpn++) { gak_format_fail("duplicate TLS ALPN extension"); return 0; }
                if (size < 2) { gak_format_fail("truncated TLS ALPN list"); return 0; }
                uint64_t list_size = gak_wire_u16(bytes, offset);
                if (list_size == 0 || list_size != size - 2) {
                    gak_format_fail("invalid TLS ALPN list length"); return 0;
                }
                uint64_t position = offset + 2, list_end = offset + size;
                while (position < list_end) {
                    uint64_t name_size = bytes[position++];
                    if (name_size > list_end - position) {
                        gak_format_fail("truncated TLS ALPN name"); return 0;
                    }
                    if (name_size == 0) { gak_format_fail("invalid TLS ALPN name"); return 0; }
                    if (selected == 3 && index >= 0 && (uint64_t)index == info->alpn_count) {
                        static const char hex[] = "0123456789abcdef";
                        uint64_t used = 0;
                        for (uint64_t i = 0; i < name_size; i++) {
                            uint8_t byte = bytes[position + i];
                            if (byte >= 33 && byte <= 126 && byte != '\\') {
                                info->alpn_name[used++] = (char)byte;
                            } else {
                                info->alpn_name[used++] = '\\';
                                info->alpn_name[used++] = 'x';
                                info->alpn_name[used++] = hex[byte >> 4];
                                info->alpn_name[used++] = hex[byte & 15];
                            }
                        }
                        info->alpn_name[used] = 0;
                    }
                    info->alpn_count++;
                    position += name_size;
                }
            }
            offset += size;
        }
    }
    if ((selected == 1 && (index < 0 || (uint64_t)index >= info->cipher_count)) ||
        (selected == 2 && (index < 0 || (uint64_t)index >= info->extension_count)) ||
        (selected == 3 && (index < 0 || (uint64_t)index >= info->alpn_count))) {
        gak_format_fail("TLS ClientHello index out of range"); return 0;
    }
    return 1;
}

uint64_t gak_native_formats_tls_hello_number(const void *source, int64_t index, uint64_t part) {
    GakTlsHello info;
    uint64_t selected = part == 5 ? 1 : part == 6 ? 2 : 0;
    if (!gak_tls_hello_parse(source, selected, index, &info)) return 0;
    switch (part) {
        case 0: return info.record_version;
        case 1: return info.legacy_version;
        case 2: return info.cipher_count;
        case 3: return info.extension_count;
        case 4: return info.alpn_count;
        case 5: return info.cipher;
        default: return info.extension_type;
    }
}

void *gak_native_formats_tls_hello_text(const void *source, int64_t index, uint64_t part) {
    GakTlsHello info;
    if (!gak_tls_hello_parse(source, part == 1 ? 3 : 0, index, &info)) return NULL;
    const char *value = part == 1 ? info.alpn_name : info.server_name;
    return gak_format_box(value, strlen(value));
}

void *gak_native_formats_tls_hello_data(const void *source, int64_t index) {
    GakTlsHello info;
    if (!gak_tls_hello_parse(source, 2, index, &info)) return NULL;
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, info.extension_start, info.extension_end, 0, 0);
}

typedef struct {
    uint64_t previous_size, size, flags, body_start, body_end;
} GakGlibcChunk;

static int gak_glibc_chunk_parse(const void *source_pointer, int64_t offset,
                                 int64_t bitness, GakGlibcChunk *chunk) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    uint64_t word;
    if (bitness == 32) word = 4;
    else if (bitness == 64) word = 8;
    else { gak_format_fail("glibc chunk bitness must be 32 or 64"); return 0; }
    uint64_t length = source->end - source->start;
    if (offset < 0) { gak_format_fail("glibc chunk offset out of range"); return 0; }
    uint64_t at = (uint64_t)offset;
    if (at > length || length - at < 2 * word) {
        gak_format_fail("truncated glibc chunk header"); return 0;
    }
    const uint8_t *bytes = source->backing + 8 + source->start + at;
    uint64_t previous_size = 0, raw_size = 0;
    for (uint64_t index = 0; index < word; index++) {
        previous_size |= (uint64_t)bytes[index] << (index * 8);
        raw_size |= (uint64_t)bytes[word + index] << (index * 8);
    }
    uint64_t size = raw_size & ~(uint64_t)7;
    if (size < 4 * word || size % (2 * word) != 0) {
        gak_format_fail("invalid glibc chunk size"); return 0;
    }
    if (size > UINT64_MAX - at) {
        gak_format_fail("glibc chunk size out of range"); return 0;
    }
    *chunk = (GakGlibcChunk){previous_size, size, raw_size & 7,
                              at + 2 * word, at + size};
    return 1;
}

uint64_t gak_native_formats_glibc_chunk_number(const void *source, int64_t offset,
                                                 int64_t bitness, uint64_t part) {
    GakGlibcChunk chunk;
    if (!gak_glibc_chunk_parse(source, offset, bitness, &chunk)) return 0;
    return part == 0 ? chunk.size : part == 1 ? chunk.previous_size : chunk.flags;
}

uint64_t gak_native_formats_glibc_chunk_next_prev_inuse(const void *source, int64_t offset,
                                                          int64_t bitness) {
    GakGlibcChunk current, next;
    if (!gak_glibc_chunk_parse(source, offset, bitness, &current)) return 0;
    if (current.flags & 2) {
        gak_format_fail("mmap glibc chunk has no adjacent chunk"); return 0;
    }
    if (current.body_end > INT64_MAX) {
        gak_format_fail("glibc chunk size out of range"); return 0;
    }
    if (!gak_glibc_chunk_parse(source, (int64_t)current.body_end, bitness, &next)) return 0;
    return next.flags & 1;
}

void *gak_native_formats_glibc_chunk_body(const void *source, int64_t offset,
                                          int64_t bitness) {
    GakGlibcChunk chunk;
    if (!gak_glibc_chunk_parse(source, offset, bitness, &chunk)) return NULL;
    const GakSourceHead *head = source;
    if (chunk.body_end > head->end - head->start) {
        gak_format_fail("glibc chunk body outside captured Source"); return NULL;
    }
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, chunk.body_start, chunk.body_end, 0, 0);
}

typedef struct {
    uint64_t start, end, timestamp_ns, original_size;
} GakPcapPacket;

static uint32_t gak_pcap_u32(const uint8_t *bytes, int big) {
    if (big) return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
                    ((uint32_t)bytes[2] << 8) | bytes[3];
    return ((uint32_t)bytes[3] << 24) | ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[1] << 8) | bytes[0];
}

static uint16_t gak_pcap_u16(const uint8_t *bytes, int big) {
    return big ? (uint16_t)((bytes[0] << 8) | bytes[1])
               : (uint16_t)((bytes[1] << 8) | bytes[0]);
}

static int gak_pcap_scan(const void *source_pointer, int64_t selected,
                         GakPcapPacket *packet, uint64_t *count, uint64_t *link_type) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    if (length < 24) { gak_format_fail("truncated PCAP file header"); return 0; }
    int big, nano;
    if (memcmp(bytes, "\xa1\xb2\xc3\xd4", 4) == 0) { big = 1; nano = 0; }
    else if (memcmp(bytes, "\xa1\xb2\x3c\x4d", 4) == 0) { big = 1; nano = 1; }
    else if (memcmp(bytes, "\xd4\xc3\xb2\xa1", 4) == 0) { big = 0; nano = 0; }
    else if (memcmp(bytes, "\x4d\x3c\xb2\xa1", 4) == 0) { big = 0; nano = 1; }
    else { gak_format_fail("not a PCAP capture"); return 0; }
    if (gak_pcap_u16(bytes + 4, big) != 2 || gak_pcap_u16(bytes + 6, big) != 4) {
        gak_format_fail("unsupported PCAP version"); return 0;
    }
    uint32_t snaplen = gak_pcap_u32(bytes + 16, big);
    if (!snaplen || snaplen > 16u * 1024u * 1024u) {
        gak_format_fail("PCAP snapshot length out of range"); return 0;
    }
    *link_type = gak_pcap_u32(bytes + 20, big) & 0xffffu;
    uint64_t cursor = 24, found_count = 0;
    while (cursor < length) {
        if (length - cursor < 16) { gak_format_fail("truncated PCAP packet header"); return 0; }
        uint64_t seconds = gak_pcap_u32(bytes + cursor, big);
        uint64_t fraction = gak_pcap_u32(bytes + cursor + 4, big);
        uint32_t captured = gak_pcap_u32(bytes + cursor + 8, big);
        uint32_t original = gak_pcap_u32(bytes + cursor + 12, big);
        if (fraction >= (nano ? 1000000000u : 1000000u)) {
            gak_format_fail("invalid PCAP packet timestamp"); return 0;
        }
        if (captured > snaplen) { gak_format_fail("PCAP packet exceeds snapshot length"); return 0; }
        uint64_t start = cursor + 16;
        if (captured > length - start) {
            gak_format_fail("PCAP packet extends beyond captured Source"); return 0;
        }
        if (found_count >= 100000) { gak_format_fail("PCAP exceeds 100000 packets"); return 0; }
        uint64_t end = start + captured;
        if (selected >= 0 && (uint64_t)selected == found_count) {
            *packet = (GakPcapPacket){start, end,
                seconds * 1000000000u + fraction * (nano ? 1u : 1000u), original};
        }
        found_count++;
        cursor = end;
    }
    if (selected >= 0 && (uint64_t)selected >= found_count) {
        gak_format_fail("PCAP packet index out of range"); return 0;
    }
    *count = found_count;
    return 1;
}

int64_t gak_native_formats_pcap_count(const void *source) {
    uint64_t count, link_type;
    if (!gak_pcap_scan(source, -1, NULL, &count, &link_type)) return -1;
    return (int64_t)count;
}

uint64_t gak_native_formats_pcap_link_type(const void *source) {
    uint64_t count, link_type;
    if (!gak_pcap_scan(source, -1, NULL, &count, &link_type)) return 0;
    return link_type;
}

uint64_t gak_native_formats_pcap_number(const void *source, int64_t index, uint64_t part) {
    GakPcapPacket packet;
    uint64_t count, link_type;
    if (index < 0 || !gak_pcap_scan(source, index, &packet, &count, &link_type)) {
        if (index < 0) gak_format_fail("PCAP packet index out of range");
        return 0;
    }
    if (part == 0) return packet.timestamp_ns;
    return part == 1 ? packet.end - packet.start : packet.original_size;
}

void *gak_native_formats_pcap_data(const void *source, int64_t index) {
    GakPcapPacket packet;
    uint64_t count, link_type;
    if (index < 0 || !gak_pcap_scan(source, index, &packet, &count, &link_type)) {
        if (index < 0) gak_format_fail("PCAP packet index out of range");
        return NULL;
    }
    if (packet.start == packet.end) { gak_format_fail("PCAP packet has no captured data"); return NULL; }
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, packet.start, packet.end, 0, 0);
}

typedef struct {
    uint16_t link_type;
    uint32_t snaplen;
    uint8_t resolution;
    int64_t offset_seconds;
} GakPcapngInterface;

typedef struct {
    uint64_t start, end, original_size, link_type, interface_id, section_index;
    uint64_t timestamp_ticks;
    uint8_t resolution;
    int64_t offset_seconds;
    int has_timestamp;
} GakPcapngPacket;

static int gak_pcapng_scan(const void *source_pointer, int64_t selected,
                           GakPcapngPacket *packet, uint64_t *count) {
    gak_formats_error = NULL;
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    uint64_t cursor = 0, blocks = 0, packet_count = 0, section_index = 0;
    GakPcapngInterface interfaces[1024];
    uint64_t interface_count = 0;
    int big = 0, seen_section = 0;
    while (cursor < length) {
        if (length - cursor < 12) { gak_format_fail("truncated PCAPNG block header"); return 0; }
        int section = memcmp(bytes + cursor, "\x0a\x0d\x0d\x0a", 4) == 0;
        if (section) {
            if (length - cursor < 28) { gak_format_fail("truncated PCAPNG section header"); return 0; }
            if (memcmp(bytes + cursor + 8, "\x1a\x2b\x3c\x4d", 4) == 0) big = 1;
            else if (memcmp(bytes + cursor + 8, "\x4d\x3c\x2b\x1a", 4) == 0) big = 0;
            else { gak_format_fail("invalid PCAPNG byte-order magic"); return 0; }
        } else if (!seen_section) { gak_format_fail("not a PCAPNG capture"); return 0; }
        uint64_t block_length = gak_pcap_u32(bytes + cursor + 4, big);
        if (block_length < 12 || (block_length & 3) || block_length > length - cursor) {
            gak_format_fail("invalid PCAPNG block length"); return 0;
        }
        uint64_t end = cursor + block_length;
        if (gak_pcap_u32(bytes + end - 4, big) != block_length) {
            gak_format_fail("PCAPNG block length trailer mismatch"); return 0;
        }
        if (blocks >= 200000) { gak_format_fail("PCAPNG exceeds 200000 blocks"); return 0; }
        blocks++;
        uint32_t kind = gak_pcap_u32(bytes + cursor, big);
        if (kind == 0x0a0d0d0a) {
            if (block_length < 28) { gak_format_fail("truncated PCAPNG section header"); return 0; }
            if (gak_pcap_u16(bytes + cursor + 12, big) != 1 ||
                gak_pcap_u16(bytes + cursor + 14, big) != 0) {
                gak_format_fail("unsupported PCAPNG version"); return 0;
            }
            if (seen_section) section_index++;
            seen_section = 1;
            interface_count = 0;
        } else if (kind == 1) {
            if (block_length < 20) { gak_format_fail("truncated PCAPNG interface block"); return 0; }
            if (interface_count >= 1024) {
                gak_format_fail("PCAPNG exceeds 1024 interfaces per section"); return 0;
            }
            uint8_t resolution = 6;
            int64_t offset_seconds = 0;
            int seen_resolution = 0, seen_offset = 0;
            uint64_t option = cursor + 16, limit = end - 4;
            while (option < limit) {
                if (limit - option < 4) { gak_format_fail("truncated PCAPNG interface option"); return 0; }
                uint16_t option_kind = gak_pcap_u16(bytes + option, big);
                uint16_t size = gak_pcap_u16(bytes + option + 2, big);
                option += 4;
                uint64_t padded = ((uint64_t)size + 3u) & ~3ull;
                if (padded > limit - option) {
                    gak_format_fail("PCAPNG interface option exceeds block"); return 0;
                }
                if (option_kind == 0) {
                    if (size || option != limit) { gak_format_fail("invalid PCAPNG end option"); return 0; }
                    break;
                }
                if (option_kind == 9) {
                    if (size != 1 || seen_resolution) {
                        gak_format_fail("invalid PCAPNG timestamp resolution option"); return 0;
                    }
                    resolution = bytes[option];
                    seen_resolution = 1;
                } else if (option_kind == 14) {
                    if (size != 8 || seen_offset) {
                        gak_format_fail("invalid PCAPNG timestamp offset option"); return 0;
                    }
                    uint64_t raw = ((uint64_t)gak_pcap_u32(bytes + option, big) << 32) |
                        gak_pcap_u32(bytes + option + 4, big);
                    memcpy(&offset_seconds, &raw, 8);
                    seen_offset = 1;
                }
                option += padded;
            }
            interfaces[interface_count++] = (GakPcapngInterface){
                gak_pcap_u16(bytes + cursor + 8, big),
                gak_pcap_u32(bytes + cursor + 12, big), resolution, offset_seconds};
        } else if (kind == 6 || kind == 3) {
            if (block_length < (kind == 6 ? 32u : 16u)) {
                gak_format_fail("truncated PCAPNG packet block"); return 0;
            }
            uint32_t interface_id = kind == 6 ? gak_pcap_u32(bytes + cursor + 8, big) : 0;
            if (interface_id >= interface_count) {
                gak_format_fail("PCAPNG packet references unknown interface"); return 0;
            }
            GakPcapngInterface interface = interfaces[interface_id];
            uint32_t original = gak_pcap_u32(bytes + cursor + (kind == 6 ? 24 : 8), big);
            uint32_t captured = kind == 6 ? gak_pcap_u32(bytes + cursor + 20, big) :
                (interface.snaplen ? (original < interface.snaplen ? original : interface.snaplen) : original);
            if (captured > 16u * 1024u * 1024u ||
                (interface.snaplen && captured > interface.snaplen)) {
                gak_format_fail("PCAPNG packet exceeds capture limit"); return 0;
            }
            uint64_t start = cursor + (kind == 6 ? 28 : 12);
            uint64_t padded = ((uint64_t)captured + 3u) & ~3ull;
            if (padded > end - 4 - start || (kind == 3 && padded != end - 4 - start)) {
                gak_format_fail("PCAPNG packet extends beyond block"); return 0;
            }
            if (packet_count >= 100000) { gak_format_fail("PCAPNG exceeds 100000 packets"); return 0; }
            if (selected >= 0 && (uint64_t)selected == packet_count) {
                uint64_t ticks = kind == 6 ?
                    ((uint64_t)gak_pcap_u32(bytes + cursor + 12, big) << 32) |
                    gak_pcap_u32(bytes + cursor + 16, big) : 0;
                *packet = (GakPcapngPacket){start, start + captured, original,
                    interface.link_type, interface_id, section_index, ticks,
                    interface.resolution, interface.offset_seconds, kind == 6};
            }
            packet_count++;
        }
        cursor = end;
    }
    if (!seen_section) { gak_format_fail("not a PCAPNG capture"); return 0; }
    if (selected >= 0 && (uint64_t)selected >= packet_count) {
        gak_format_fail("PCAPNG packet index out of range"); return 0;
    }
    *count = packet_count;
    return 1;
}

int64_t gak_native_formats_pcapng_count(const void *source) {
    uint64_t count;
    if (!gak_pcapng_scan(source, -1, NULL, &count)) return -1;
    return (int64_t)count;
}

uint64_t gak_native_formats_pcapng_number(const void *source, int64_t index, uint64_t part) {
    GakPcapngPacket packet;
    uint64_t count;
    if (index < 0 || !gak_pcapng_scan(source, index, &packet, &count)) {
        if (index < 0) gak_format_fail("PCAPNG packet index out of range");
        return 0;
    }
    switch (part) {
        case 0: return packet.link_type;
        case 1: return packet.interface_id;
        case 2: return packet.section_index;
        case 3:
            if (!packet.has_timestamp) { gak_format_fail("PCAPNG packet has no timestamp"); return 0; }
            return packet.timestamp_ticks;
        case 4: return packet.end - packet.start;
        case 5: return packet.original_size;
        default: {
            if (!packet.has_timestamp) { gak_format_fail("PCAPNG packet has no timestamp"); return 0; }
            unsigned __int128 ticks = packet.timestamp_ticks;
            unsigned __int128 nanos;
            uint8_t resolution = packet.resolution;
            if (resolution & 0x80) {
                nanos = (ticks * 1000000000u) >> (resolution & 0x7f);
            } else if (resolution <= 9) {
                nanos = ticks;
                for (uint8_t exponent = resolution; exponent < 9; exponent++) nanos *= 10u;
            } else if (resolution - 9 > 38) {
                nanos = 0;
            } else {
                unsigned __int128 divisor = 1;
                for (uint8_t exponent = 9; exponent < resolution; exponent++) divisor *= 10u;
                nanos = ticks / divisor;
            }
            __int128 adjusted = (__int128)nanos + (__int128)packet.offset_seconds * 1000000000;
            if (adjusted < 0 || (unsigned __int128)adjusted > UINT64_MAX) {
                gak_format_fail("PCAPNG timestamp outside u64 nanoseconds"); return 0;
            }
            return (uint64_t)adjusted;
        }
    }
}

void *gak_native_formats_pcapng_data(const void *source, int64_t index) {
    GakPcapngPacket packet;
    uint64_t count;
    if (index < 0 || !gak_pcapng_scan(source, index, &packet, &count)) {
        if (index < 0) gak_format_fail("PCAPNG packet index out of range");
        return NULL;
    }
    if (packet.start == packet.end) { gak_format_fail("PCAPNG packet has no captured data"); return NULL; }
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, packet.start, packet.end, 0, 0);
}

typedef struct {
    const uint8_t *name;
    uint64_t name_size;
    uint64_t start;
    uint64_t end;
} GakArchiveMember;

static int gak_archive_decimal(const uint8_t *text, uint64_t width, uint64_t *result) {
    uint64_t used = 0, value = 0;
    while (used < width && text[used] != ' ') {
        uint8_t digit = text[used++];
        if (digit < '0' || digit > '9' || value > (UINT64_MAX - (digit - '0')) / 10)
            return 0;
        value = value * 10 + digit - '0';
    }
    if (!used) return 0;
    *result = value;
    return 1;
}

static int gak_archive_scan(const void *source_pointer, int64_t selected,
                            GakArchiveMember *member, uint64_t *total,
                            const void *query, int64_t *found) {
    gak_formats_error = NULL;
    if (selected < -1) { gak_format_fail("archive member index out of range"); return 0; }
    if (!source_pointer) { gak_format_fail("invalid Source"); return 0; }
    const GakSourceHead *source = source_pointer;
    if (!source->backing || source->start > source->end) {
        gak_format_fail("invalid Source"); return 0;
    }
    uint64_t backing_size;
    memcpy(&backing_size, source->backing, 8);
    if (source->end > backing_size) { gak_format_fail("invalid Source"); return 0; }
    const uint8_t *bytes = source->backing + 8 + source->start;
    uint64_t length = source->end - source->start;
    if (length >= 8 && memcmp(bytes, "!<thin>\n", 8) == 0) {
        gak_format_fail("thin archives with external members are unsupported"); return 0;
    }
    if (length < 8 || memcmp(bytes, "!<arch>\n", 8) != 0) {
        gak_format_fail("not an ar archive"); return 0;
    }
    const uint8_t *names = NULL;
    uint64_t names_size = 0, count = 0, cursor = 8;
    while (cursor < length) {
        if (length - cursor < 60) {
            gak_format_fail("truncated archive member header"); return 0;
        }
        const uint8_t *header = bytes + cursor;
        if (header[58] != '`' || header[59] != '\n') {
            gak_format_fail("invalid archive member header terminator"); return 0;
        }
        uint64_t size;
        if (!gak_archive_decimal(header + 48, 10, &size)) {
            gak_format_fail("invalid archive decimal field"); return 0;
        }
        uint64_t start = cursor + 60;
        if (size > length - start) {
            gak_format_fail("archive member extends beyond captured Source"); return 0;
        }
        uint64_t end = start + size, data_start = start;
        uint64_t name_size = 0;
        while (name_size < 16 && header[name_size] != ' ') name_size++;
        const uint8_t *name = header;
        int include = 1;
        if (name_size == 2 && memcmp(name, "//", 2) == 0) {
            if (size > 16u * 1024u * 1024u) {
                gak_format_fail("archive name table exceeds 16 MiB"); return 0;
            }
            names = bytes + start;
            names_size = size;
            include = 0;
        } else if ((name_size == 1 && name[0] == '/') ||
                   (name_size == 7 && memcmp(name, "/SYM64/", 7) == 0) ||
                   (name_size >= 9 && memcmp(name, "__.SYMDEF", 9) == 0)) {
            include = 0;
        } else if (name_size >= 3 && memcmp(name, "#1/", 3) == 0) {
            uint64_t width;
            if (!gak_archive_decimal(name + 3, name_size - 3, &width) ||
                width > size || width > 4096) {
                gak_format_fail("invalid BSD archive member name length"); return 0;
            }
            name = bytes + start;
            name_size = width;
            for (uint64_t byte = 0; byte < width; byte++) {
                if (name[byte] == 0) { name_size = byte; break; }
            }
            data_start += width;
        } else if (name_size > 1 && name[0] == '/') {
            uint64_t offset;
            if (!gak_archive_decimal(name + 1, name_size - 1, &offset)) {
                gak_format_fail("invalid archive long-name reference"); return 0;
            }
            if (!names) {
                gak_format_fail("archive long-name table is missing"); return 0;
            }
            if (offset >= names_size) {
                gak_format_fail("archive long-name offset out of range"); return 0;
            }
            name = names + offset;
            name_size = 0;
            while (offset + name_size < names_size && name[name_size] != '\n') name_size++;
            if (offset + name_size == names_size) {
                gak_format_fail("unterminated archive long name"); return 0;
            }
            if (name_size && name[name_size - 1] == '/') name_size--;
        } else if (name_size && name[name_size - 1] == '/') {
            name_size--;
        }
        if (include) {
            if (!name_size) { gak_format_fail("empty archive member name"); return 0; }
            if (name_size > 4096) {
                gak_format_fail("archive member name exceeds 4096 bytes"); return 0;
            }
            if (!gak_clr_utf8_valid(name, name_size)) {
                gak_format_fail("invalid archive member name UTF-8"); return 0;
            }
            if (count >= 10000) { gak_format_fail("archive exceeds 10000 members"); return 0; }
            if (selected >= 0 && count == (uint64_t)selected) {
                *member = (GakArchiveMember){name, name_size, data_start, end};
            }
            if (query && found && *found < 0) {
                uint64_t query_size;
                memcpy(&query_size, query, 8);
                if (query_size == name_size &&
                    memcmp((const uint8_t *)query + 8, name, (size_t)name_size) == 0)
                    *found = (int64_t)count;
            }
            count++;
        }
        if (size & 1) {
            if (end == length) {
                gak_format_fail("missing archive member alignment byte"); return 0;
            }
            if (bytes[end] != '\n') {
                gak_format_fail("invalid archive member alignment byte"); return 0;
            }
        }
        cursor = end + (size & 1);
    }
    if (selected >= 0 && (uint64_t)selected >= count) {
        gak_format_fail("archive member index out of range"); return 0;
    }
    *total = count;
    return 1;
}

int64_t gak_native_formats_archive_count(const void *source) {
    uint64_t count;
    if (!gak_archive_scan(source, -1, NULL, &count, NULL, NULL)) return -1;
    return (int64_t)count;
}

int64_t gak_native_formats_archive_index(const void *source, const void *name) {
    gak_formats_error = NULL;
    if (!name) { gak_format_fail("invalid archive member name"); return -1; }
    uint64_t count;
    int64_t found = -1;
    if (!gak_archive_scan(source, -1, NULL, &count, name, &found)) return -1;
    if (found < 0) gak_format_fail("archive member not found");
    return found;
}

void *gak_native_formats_archive_name(const void *source, int64_t index) {
    if (index < 0) { gak_format_fail("archive member index out of range"); return NULL; }
    GakArchiveMember member;
    uint64_t count;
    if (!gak_archive_scan(source, index, &member, &count, NULL, NULL)) return NULL;
    return gak_format_box((const char *)member.name, (size_t)member.name_size);
}

uint64_t gak_native_formats_archive_number(const void *source, int64_t index, uint64_t part) {
    if (index < 0) { gak_format_fail("archive member index out of range"); return 0; }
    GakArchiveMember member;
    uint64_t count;
    if (!gak_archive_scan(source, index, &member, &count, NULL, NULL)) return 0;
    return part ? member.end - member.start : member.start;
}

void *gak_native_formats_archive_data(const void *source, int64_t index) {
    if (index < 0) { gak_format_fail("archive member index out of range"); return NULL; }
    GakArchiveMember member;
    uint64_t count;
    if (!gak_archive_scan(source, index, &member, &count, NULL, NULL)) return NULL;
    GakFormat format = {0};
    format.source = source;
    return gak_format_range(&format, member.start, member.end, 0, 0);
}
