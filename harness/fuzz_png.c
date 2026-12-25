#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "png.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;

    if (!png_image_begin_read_from_memory(&image, data, size))
        return 0;

    image.format = PNG_FORMAT_RGBA;
    size_t bufsize = PNG_IMAGE_SIZE(image);
    if (bufsize > 64 * 1024 * 1024) {   // 擋超大圖,避免 OOM 誤報
        png_image_free(&image);
        return 0;
    }
    void *buf = malloc(bufsize);
    if (buf) {
        png_image_finish_read(&image, NULL, buf, 0, NULL);
        free(buf);
    }
    png_image_free(&image);   // CVE-2019-7317 就在這個呼叫裡
    return 0;
}
