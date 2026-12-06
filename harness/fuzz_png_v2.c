/*
 * fuzz_png_v2.c - libpng read harness, version 2
 *
 * What changed from v1 (fuzz_png.c), and why (from the v1 coverage gaps):
 *   1. Low-level sequential API (png_read_info / png_read_row / png_read_end):
 *      v1 only used the simplified API, which always decodes to one format.
 *   2. Every png_get_* accessor is called after png_read_info: pngget.c was 0.5%.
 *   3. Transforms (pngrtran.c) are switched on and off per input.
 *   4. The simplified API is still run, but with one of 19 output formats,
 *      colour-map output, background compositing and bottom-up rows
 *      (pngread.c was 26.5%).
 *   5. CRC and Adler-32 errors are ignored on the low-level path, as in the
 *      OSS-Fuzz harness, so mutated chunks are still parsed instead of
 *      being rejected at the checksum.
 *
 * The options come from a hash of the input, so the input stays an ordinary
 * PNG file: seeds and the dictionary keep working unchanged, and each input
 * still gets its own, reproducible set of options.
 *
 * Warnings and errors are swallowed (no stderr output), and image size and
 * chunk memory are capped so that one input stays fast.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <png.h>

#define MAX_DIM        2048u
#define MAX_CHUNK_MEM  (2u * 1024u * 1024u)
#define MAX_IMAGE_MEM  (32u * 1024u * 1024u)

static uint64_t options_from(const uint8_t *d, size_t n) {
    uint64_t h = 1469598103934665603ULL;               /* FNV-1a 64 */
    for (size_t i = 0; i < n; i++) { h ^= d[i]; h *= 1099511628211ULL; }
    h ^= h >> 33; h *= 0xff51afd7ed558ccdULL; h ^= h >> 33;   /* mix */
    return h;
}
#define OPT(bit) ((opt >> (bit)) & 1u)
/* A second, independent word, used to make the expensive options rarer:
   gamma handling builds 16-bit lookup tables and quantizing builds a colour
   cube, and switching them on for every input made the harness ~15x slower. */
static uint64_t second_word(uint64_t opt) {
    uint64_t x = opt * 0x9E3779B97F4A7C15ULL;
    return x ^ (x >> 29);
}
#define OPT2(bit) ((opt2 >> (bit)) & 1u)

typedef struct { const uint8_t *data; size_t size, pos; } mem_reader;

static void read_mem(png_structp p, png_bytep out, size_t len) {
    mem_reader *m = (mem_reader *)png_get_io_ptr(p);
    if (len > m->size - m->pos) png_error(p, "read past end of input");
    memcpy(out, m->data + m->pos, len);
    m->pos += len;
}
static void quiet_error(png_structp p, png_const_charp msg) { (void)msg; png_longjmp(p, 1); }
static void quiet_warning(png_structp p, png_const_charp msg) { (void)p; (void)msg; }

/* Call every accessor once; the results are not needed, only the code paths. */
static void touch_info(png_structp p, png_infop i) {
    png_uint_32 w, h; int bd, ct, il, cm, fm;
    png_get_IHDR(p, i, &w, &h, &bd, &ct, &il, &cm, &fm);
    (void)png_get_valid(p, i, 0xffffffffu);
    (void)png_get_rowbytes(p, i); (void)png_get_channels(p, i);
    (void)png_get_image_width(p, i); (void)png_get_image_height(p, i);
    (void)png_get_bit_depth(p, i); (void)png_get_color_type(p, i);
    (void)png_get_interlace_type(p, i); (void)png_get_signature(p, i);
    { png_colorp pal; int n; png_get_PLTE(p, i, &pal, &n); }
#ifdef PNG_gAMA_SUPPORTED
    { double g; png_fixed_point gf; png_get_gAMA(p, i, &g); png_get_gAMA_fixed(p, i, &gf); }
#endif
#ifdef PNG_cHRM_SUPPORTED
    { double a, b, c, d, e, f, g, k; png_get_cHRM(p, i, &a, &b, &c, &d, &e, &f, &g, &k);
      double x[9]; png_get_cHRM_XYZ(p, i, &x[0], &x[1], &x[2], &x[3], &x[4], &x[5], &x[6], &x[7], &x[8]); }
#endif
#ifdef PNG_sRGB_SUPPORTED
    { int intent; png_get_sRGB(p, i, &intent); }
#endif
#ifdef PNG_iCCP_SUPPORTED
    { png_charp name; int ctype; png_bytep prof; png_uint_32 len; png_get_iCCP(p, i, &name, &ctype, &prof, &len); }
#endif
#ifdef PNG_sPLT_SUPPORTED
    { png_sPLT_tp s; (void)png_get_sPLT(p, i, &s); }
#endif
#ifdef PNG_hIST_SUPPORTED
    { png_uint_16p hist; png_get_hIST(p, i, &hist); }
#endif
#ifdef PNG_bKGD_SUPPORTED
    { png_color_16p bg; png_get_bKGD(p, i, &bg); }
#endif
#ifdef PNG_tRNS_SUPPORTED
    { png_bytep t; int n; png_color_16p tc; png_get_tRNS(p, i, &t, &n, &tc); }
#endif
#ifdef PNG_sBIT_SUPPORTED
    { png_color_8p sig; png_get_sBIT(p, i, &sig); }
#endif
#ifdef PNG_pHYs_SUPPORTED
    { png_uint_32 rx, ry; int ut; png_get_pHYs(p, i, &rx, &ry, &ut);
      (void)png_get_x_pixels_per_meter(p, i); (void)png_get_y_pixels_per_meter(p, i);
      (void)png_get_pixel_aspect_ratio(p, i); (void)png_get_pixels_per_inch(p, i); }
#endif
#ifdef PNG_oFFs_SUPPORTED
    { png_int_32 ox, oy; int ut; png_get_oFFs(p, i, &ox, &oy, &ut);
      (void)png_get_x_offset_microns(p, i); (void)png_get_y_offset_pixels(p, i); }
#endif
#ifdef PNG_pCAL_SUPPORTED
    { png_charp purpose, units; png_charpp params; png_int_32 x0, x1; int type, np;
      png_get_pCAL(p, i, &purpose, &x0, &x1, &type, &np, &units, &params); }
#endif
#ifdef PNG_sCAL_SUPPORTED
    { int unit; double sw, sh; png_charp ws, hs;
      png_get_sCAL(p, i, &unit, &sw, &sh); png_get_sCAL_s(p, i, &unit, &ws, &hs); }
#endif
#ifdef PNG_TEXT_SUPPORTED
    { png_textp t; int n; png_get_text(p, i, &t, &n); }
#endif
#ifdef PNG_tIME_SUPPORTED
    { png_timep t; png_get_tIME(p, i, &t); }
#endif
#ifdef PNG_eXIf_SUPPORTED
    { png_uint_32 n; png_bytep e; png_get_eXIf_1(p, i, &n, &e); }
#endif
#ifdef PNG_cICP_SUPPORTED
    { png_byte a, b, c, d; png_get_cICP(p, i, &a, &b, &c, &d); }
#endif
#ifdef PNG_cLLI_SUPPORTED
    { png_uint_32 a, b; png_get_cLLI_fixed(p, i, &a, &b); }
#endif
#ifdef PNG_mDCV_SUPPORTED
    { png_fixed_point c[8]; png_uint_32 a, b;
      png_get_mDCV_fixed(p, i, &c[0], &c[1], &c[2], &c[3], &c[4], &c[5], &c[6], &c[7], &a, &b); }
#endif
#ifdef PNG_STORE_UNKNOWN_CHUNKS_SUPPORTED
    { png_unknown_chunkp u; (void)png_get_unknown_chunks(p, i, &u); }
#endif
}

/* Part 1: the low-level sequential reader, with input-chosen transforms. */
static void read_lowlevel(const uint8_t *data, size_t size, uint64_t opt) {
    png_structp p = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, quiet_error, quiet_warning);
    if (!p) return;
    png_infop info = png_create_info_struct(p), end = png_create_info_struct(p);
    png_bytep volatile row = NULL;
    png_bytepp volatile rows = NULL;
    png_bytep volatile image = NULL;
    if (!info || !end || setjmp(png_jmpbuf(p))) {
        free(row); free(rows); free(image);
        png_destroy_read_struct(&p, &info, &end);
        return;
    }
    mem_reader m = { data, size, 0 };
    png_set_read_fn(p, &m, read_mem);
    png_set_user_limits(p, MAX_DIM, MAX_DIM);
    png_set_chunk_malloc_max(p, MAX_CHUNK_MEM);
    png_set_chunk_cache_max(p, 128);
    png_set_crc_action(p, PNG_CRC_QUIET_USE, PNG_CRC_QUIET_USE);
#ifdef PNG_IGNORE_ADLER32
    png_set_option(p, PNG_IGNORE_ADLER32, PNG_OPTION_ON);
#endif
    if (OPT(0)) png_set_benign_errors(p, 1);
#ifdef PNG_HANDLE_AS_UNKNOWN_SUPPORTED
    if (OPT(1)) png_set_keep_unknown_chunks(p, PNG_HANDLE_CHUNK_ALWAYS, NULL, 0);
#endif

    uint64_t opt2 = second_word(opt);
    png_read_info(p, info);
    touch_info(p, info);

    png_uint_32 w, h; int bd, ct, il;
    png_get_IHDR(p, info, &w, &h, &bd, &ct, &il, NULL, NULL);

    /* Transforms: each bit switches one on (pngrtran.c / pngtrans.c). */
    if (OPT(2))  png_set_expand(p);
    if (OPT(3))  png_set_palette_to_rgb(p);
    if (OPT(4))  png_set_expand_gray_1_2_4_to_8(p);
    if (OPT(5))  png_set_tRNS_to_alpha(p);
    if (OPT(6))  png_set_strip_16(p); else if (OPT(7)) png_set_scale_16(p);
    if (OPT(8))  png_set_gray_to_rgb(p);
    if (OPT(9) && (ct & PNG_COLOR_MASK_COLOR))
        png_set_rgb_to_gray_fixed(p, OPT(10) ? 2 : 1, -1, -1);
    if (OPT(11)) png_set_strip_alpha(p);
    if (OPT(12)) png_set_packing(p);
    if (OPT(13)) png_set_packswap(p);
    if (OPT(14)) png_set_invert_mono(p);
    if (OPT(15)) png_set_bgr(p);
    if (OPT(16)) png_set_swap_alpha(p);
    if (OPT(17)) png_set_invert_alpha(p);
    if (OPT(18)) png_set_filler(p, 0xff, OPT(19) ? PNG_FILLER_BEFORE : PNG_FILLER_AFTER);
    if (OPT(20)) png_set_swap(p);
#ifdef PNG_sBIT_SUPPORTED
    { png_color_8p sig; if (OPT(21) && png_get_sBIT(p, info, &sig)) png_set_shift(p, sig); }
#endif
    if (OPT2(0) && OPT2(1))                     /* 1 in 4 inputs */
    switch ((opt >> 22) & 3u) {
        case 1: png_set_gamma(p, 2.2, 0.45455); break;
        case 2: png_set_alpha_mode(p, PNG_ALPHA_PREMULTIPLIED, PNG_DEFAULT_sRGB); break;
        case 3: png_set_alpha_mode(p, PNG_ALPHA_OPTIMIZED, PNG_GAMMA_LINEAR); break;
    }
#ifdef PNG_READ_BACKGROUND_SUPPORTED
    if (OPT(24)) {
        png_color_16p file_bg;
        if (OPT(25) && png_get_bKGD(p, info, &file_bg))
            png_set_background(p, file_bg, PNG_BACKGROUND_GAMMA_FILE, 1, 1.0);
        else {
            png_color_16 bg = { 0, (png_uint_16)(opt >> 40), (png_uint_16)(opt >> 48), (png_uint_16)(opt >> 56), 0 };
            png_set_background(p, &bg, PNG_BACKGROUND_GAMMA_SCREEN, 0, 1.0);
        }
    }
#endif
#ifdef PNG_READ_QUANTIZE_SUPPORTED
    if (OPT(26) && OPT2(2) && OPT2(3) && ct == PNG_COLOR_TYPE_RGB && bd == 8) {   /* 1 in 8 */
        png_color pal[16];                          /* small palette: quantizing cost grows fast with size */
        for (int k = 0; k < 16; k++) { pal[k].red = (png_byte)(k << 4); pal[k].green = (png_byte)(255 - (k << 4)); pal[k].blue = (png_byte)(k * 37); }
        png_set_quantize(p, pal, 16, OPT(27) ? 8 : 16, NULL, OPT(28));
    }
#endif
    int passes = png_set_interlace_handling(p);
    png_read_update_info(p, info);

    size_t rowbytes = png_get_rowbytes(p, info);
    if (rowbytes == 0 || rowbytes > (MAX_IMAGE_MEM / 8)) png_error(p, "row too large");

    if (OPT(29)) {
        /* skip the image data and go straight to png_read_end */
    } else if (OPT(30) && (size_t)h * rowbytes <= MAX_IMAGE_MEM) {
        /* whole image at once: png_read_image */
        image = (png_bytep)malloc((size_t)h * rowbytes);
        rows = (png_bytepp)malloc(h * sizeof(png_bytep));
        if (!image || !rows) png_error(p, "oom");
        for (png_uint_32 y = 0; y < h; y++) rows[y] = image + (size_t)y * rowbytes;
        png_read_image(p, rows);
    } else {
        /* row by row: png_read_row, every pass */
        row = (png_bytep)malloc(rowbytes);
        if (!row) png_error(p, "oom");
        for (int pass = 0; pass < passes; pass++)
            for (png_uint_32 y = 0; y < h; y++) png_read_row(p, row, NULL);
    }
    png_read_end(p, end);
    touch_info(p, end);

    free(row); free(rows); free(image);
    png_destroy_read_struct(&p, &info, &end);
}

/* Part 2: the simplified API, with an input-chosen output format. */
static const png_uint_32 kFormats[] = {
    PNG_FORMAT_GRAY, PNG_FORMAT_GA, PNG_FORMAT_AG, PNG_FORMAT_RGB, PNG_FORMAT_BGR,
    PNG_FORMAT_RGBA, PNG_FORMAT_ARGB, PNG_FORMAT_BGRA, PNG_FORMAT_ABGR,
    PNG_FORMAT_LINEAR_Y, PNG_FORMAT_LINEAR_Y_ALPHA, PNG_FORMAT_LINEAR_RGB, PNG_FORMAT_LINEAR_RGB_ALPHA,
    PNG_FORMAT_RGB_COLORMAP, PNG_FORMAT_BGR_COLORMAP, PNG_FORMAT_RGBA_COLORMAP,
    PNG_FORMAT_ARGB_COLORMAP, PNG_FORMAT_BGRA_COLORMAP, PNG_FORMAT_ABGR_COLORMAP,
};

static void read_simplified(const uint8_t *data, size_t size, uint64_t opt) {
    png_image image;
    memset(&image, 0, sizeof image);
    image.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&image, data, size)) return;
    if (image.width > MAX_DIM || image.height > MAX_DIM) { png_image_free(&image); return; }

    image.format = kFormats[(opt >> 32) % (sizeof kFormats / sizeof kFormats[0])];
    if (OPT(37)) image.flags |= PNG_IMAGE_FLAG_16BIT_sRGB;

    size_t stride = PNG_IMAGE_ROW_STRIDE(image);
    size_t bytes = PNG_IMAGE_BUFFER_SIZE(image, stride);
    void *buf = (bytes > 0 && bytes <= MAX_IMAGE_MEM) ? malloc(bytes) : NULL;
    void *cmap = (image.format & PNG_FORMAT_FLAG_COLORMAP) ? malloc(PNG_IMAGE_COLORMAP_SIZE(image)) : NULL;
    png_color bg = { (png_byte)(opt >> 40), (png_byte)(opt >> 48), (png_byte)(opt >> 56) };

    if (buf && (cmap || !(image.format & PNG_FORMAT_FLAG_COLORMAP)))
        png_image_finish_read(&image, OPT(38) ? &bg : NULL, buf,
                              OPT(39) ? -(png_int_32)stride : (png_int_32)stride, cmap);
    free(cmap); free(buf);
    png_image_free(&image);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    uint64_t opt = options_from(data, size);
    read_lowlevel(data, size, opt);
    read_simplified(data, size, opt);
    return 0;
}
