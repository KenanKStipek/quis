/** A placeholder icon: a `size`×`size` RGBA PNG, its image data stored (no zlib). */
export function icon(size: number): Buffer;
/** A zlib stream of stored deflate blocks holding `data`. */
export function zlibStored(data: Buffer): Buffer;
