const CUSTOM_DATA_PREFIX = "custom:data:";

/** Maximum size of the source file accepted by the desktop picker. */
export const MAX_CUSTOM_ICON_FILE_BYTES = 8 * 1024 * 1024;
/** SVG files are kept in their original form, but remain small. */
export const MAX_CUSTOM_ICON_SVG_BYTES = 16 * 1024;
/** TypeScript and Rust use the same limit for the stored data URL. */
export const MAX_CUSTOM_ICON_DATA_URL_LENGTH = 32 * 1024;
export const CUSTOM_ICON_SIZE = 64;

const IMAGE_MIME =
  /^image\/(?:png|x-png|apng|jpeg|pjpeg|gif|webp|svg\+xml|x-icon|vnd\.microsoft\.icon|bmp|x-bmp|avif)$/i;
/**
 * Windows takes a picked file's type from the registry, which often has none
 * (or an alias) for `.ico`, `.svg`, `.webp` or `.avif`, so the name decides.
 */
const IMAGE_EXTENSION = /\.(?:png|apng|jpe?g|jfif|pjpeg|pjp|gif|webp|svgz?|ico|cur|bmp|avif)$/i;

/** File types offered by the picker: MIME types plus extensions for Windows. */
export const CUSTOM_ICON_ACCEPT =
  "image/png,image/jpeg,image/gif,image/webp,image/svg+xml,image/x-icon,image/bmp,image/avif," +
  ".png,.jpg,.jpeg,.jfif,.gif,.webp,.svg,.ico,.bmp,.avif";
const DATA_URL =
  /^data:(image\/(?:png|jpeg|gif|webp|svg\+xml|x-icon|avif));base64,([a-z0-9+/]+={0,2})$/i;

function validDataUrl(value: string): boolean {
  if (value.length > MAX_CUSTOM_ICON_DATA_URL_LENGTH) return false;
  const match = DATA_URL.exec(value);
  return match !== null && (match[2]?.length ?? 0) > 0;
}

/** Turn a FileReader data URL into the value stored in a host/group icon field. */
export function customIconFromDataUrl(dataUrl: string): string | null {
  const value = dataUrl.trim();
  return validDataUrl(value) ? `${CUSTOM_DATA_PREFIX}${value}` : null;
}

/** Return a stored custom icon's image source, or null for built-in/invalid ids. */
export function customIconSource(value: string | null | undefined): string | null {
  if (!value?.startsWith(CUSTOM_DATA_PREFIX)) return null;
  const dataUrl = value.slice(CUSTOM_DATA_PREFIX.length);
  return validDataUrl(dataUrl) ? dataUrl : null;
}

export function isSupportedImageMime(mime: string): boolean {
  return IMAGE_MIME.test(mime.trim());
}

/** How a picked file is stored: SVG kept as is, any other image re-encoded, or null. */
export function customIconFileKind(file: Pick<File, "name" | "type">): "svg" | "raster" | null {
  const mime = file.type.trim().toLowerCase();
  if (mime === "image/svg+xml") return "svg";
  if (isSupportedImageMime(mime)) return "raster";
  // An empty or generic type: trust the extension; the decoder still has the last word.
  if (mime && mime !== "application/octet-stream") return null;
  if (!IMAGE_EXTENSION.test(file.name)) return null;
  return /\.svgz?$/i.test(file.name) ? "svg" : "raster";
}

export function isCustomIcon(value: string | null | undefined): boolean {
  return customIconSource(value) !== null;
}

function readFileAsDataUrl(file: File): Promise<string | null> {
  return new Promise((resolve) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : null);
    reader.onerror = () => resolve(null);
    reader.readAsDataURL(file);
  });
}

function loadImage(source: string): Promise<HTMLImageElement | null> {
  return new Promise((resolve) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => resolve(null);
    image.src = source;
  });
}

/**
 * Resize raster images to a transparent 64×64 PNG before storing them. SVG is
 * intentionally kept as SVG so vector icons remain crisp at any display size.
 */
export async function resizeCustomIconFile(file: File): Promise<string | null> {
  const kind = customIconFileKind(file);
  if (!kind || file.size > MAX_CUSTOM_ICON_FILE_BYTES) return null;
  if (kind === "svg") {
    if (file.size > MAX_CUSTOM_ICON_SVG_BYTES) return null;
    const dataUrl = await readFileAsDataUrl(file);
    // FileReader labels the data with the file's own (possibly empty) type.
    const svg = dataUrl?.replace(/^data:[^;,]*;base64,/, "data:image/svg+xml;base64,");
    return svg ? customIconFromDataUrl(svg) : null;
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const image = await loadImage(objectUrl);
    if (!image || image.naturalWidth <= 0 || image.naturalHeight <= 0) return null;
    const canvas = document.createElement("canvas");
    canvas.width = CUSTOM_ICON_SIZE;
    canvas.height = CUSTOM_ICON_SIZE;
    const context = canvas.getContext("2d");
    if (!context) return null;
    context.clearRect(0, 0, CUSTOM_ICON_SIZE, CUSTOM_ICON_SIZE);
    const scale = Math.min(
      CUSTOM_ICON_SIZE / image.naturalWidth,
      CUSTOM_ICON_SIZE / image.naturalHeight,
    );
    const width = image.naturalWidth * scale;
    const height = image.naturalHeight * scale;
    context.drawImage(
      image,
      (CUSTOM_ICON_SIZE - width) / 2,
      (CUSTOM_ICON_SIZE - height) / 2,
      width,
      height,
    );
    return customIconFromDataUrl(canvas.toDataURL("image/png"));
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
