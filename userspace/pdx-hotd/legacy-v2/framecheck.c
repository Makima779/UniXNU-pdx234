// Offline validator only. Read a framed stream on stdin and require a final END.
#include "frame.h"
#include <stdio.h>
static unsigned char buf[CHUNK];
int main(void) {
    unsigned char h[HEADER];
    if (crc32(0,(const Bytef *)"123456789",9)!=0xcbf43926UL) return 1;
    while (fread(h,1,sizeof h,stdin)==sizeof h && valid(h)) {
        unsigned n=read32(h+8);
        if (fread(buf,1,n,stdin)!=n || read32(h+12)!=checksum(h,buf,n)) return 2;
        if (read32(h+4)==END)
            return n==0 && fgetc(stdin)==EOF && !ferror(stdin) ? 0 : 3;
        if (read32(h+4)!=DATA || !n) return 4;
    }
    return 5;
}
