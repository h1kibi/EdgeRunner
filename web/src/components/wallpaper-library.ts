import { z } from "zod";

function hasBytes(header: Uint8Array, signature: number[]) {
  return signature.every((byte, index) => header[index] === byte);
}

function isAvif(header: string) {
  const isAvifBrand = (brand: string) => brand === "avif" || brand === "avis";
  if (isAvifBrand(header.slice(8, 12))) return true;
  for (let offset = 16; offset + 4 <= header.length; offset += 4) {
    if (isAvifBrand(header.slice(offset, offset + 4))) return true;
  }
  return false;
}

const jpeg = { kind: "image", mime: "image/jpeg", check: (header: Uint8Array) => hasBytes(header, [0xff, 0xd8, 0xff]) } as const;
const formats = {
  png: {
    kind: "image",
    mime: "image/png",
    check: (header: Uint8Array) => hasBytes(header, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  },
  jpg: jpeg,
  jpeg,
  webp: { kind: "image", mime: "image/webp", check: (_: Uint8Array, text: string) => text.startsWith("RIFF") && text.slice(8, 12) === "WEBP" },
  avif: { kind: "image", mime: "image/avif", check: (_: Uint8Array, text: string) => text.slice(4, 8) === "ftyp" && isAvif(text) },
  mp4: { kind: "video", mime: "video/mp4", check: (_: Uint8Array, text: string) => text.slice(4, 8) === "ftyp" && !isAvif(text) },
  webm: { kind: "video", mime: "video/webm", check: (header: Uint8Array) => hasBytes(header, [0x1a, 0x45, 0xdf, 0xa3]) },
} as const;

export const WALLPAPER_ACCEPT = Object.keys(formats).map((extension) => `.${extension}`).join(",");

type Extension = keyof typeof formats;
type WallpaperKind = (typeof formats)[Extension]["kind"];

const mediaPath = "/ui-media/background/";
const catalogPath = `${mediaPath}library.json`;
const entryId = /^[a-f\d]{64}$/;
const catalog = z.object({
  items: z.array(z.object({
    id: z.string().regex(entryId),
    name: z.string().min(1),
    folder: z.string(),
    kind: z.enum(["image", "video"]),
    url: z.string(),
  })),
});

type FolderWallpaper = z.infer<typeof catalog>["items"][number] & { source: "folder" };
type ImportedWallpaper = { source: "local"; id: string; name: string; kind: WallpaperKind; blob: Blob };
export type Wallpaper = FolderWallpaper | ImportedWallpaper;
export type WallpaperSelection = Pick<Wallpaper, "source" | "id">;

const databaseName = "edgerunner-wallpaper-library";
const storeName = "wallpapers";

const empty = {
  folder: [] as FolderWallpaper[],
  imports: null as ImportedWallpaper[] | null,
  folderLoading: true,
  folderError: "",
  localError: "",
  playbackError: null as string | null,
};
let current = empty;
let folderRequest: Promise<void> | undefined;
let localRequest: Promise<void> | undefined;
const listeners = new Set<() => void>();

export function subscribeToWallpapers(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export const getWallpaperSnapshot = () => current;
export const getServerWallpaperSnapshot = () => empty;

function publish(patch: Partial<typeof empty>) {
  current = { ...current, ...patch };
  for (const listener of listeners) listener();
}

export function reportWallpaperPlaybackError(id: string, failed: boolean) {
  if (failed) publish({ playbackError: id });
  else if (current.playbackError === id) publish({ playbackError: null });
}

function extensionOf(name: string) {
  const extension = name.split(".").at(-1)?.toLowerCase() ?? "";
  return name.includes(".") && Object.hasOwn(formats, extension) ? (extension as Extension) : null;
}

function openDatabase() {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open(databaseName, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(storeName, { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function readImports() {
  const database = await openDatabase();
  try {
    const request: IDBRequest<ImportedWallpaper[]> = database.transaction(storeName).objectStore(storeName).getAll();
    return await new Promise<ImportedWallpaper[]>((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    database.close();
  }
}

async function writeImports(write: (store: IDBObjectStore) => void) {
  const database = await openDatabase();
  try {
    const transaction = database.transaction(storeName, "readwrite");
    await new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve();
      transaction.onabort = () => reject(transaction.error);
      write(transaction.objectStore(storeName));
    });
  } finally {
    database.close();
  }
}

export function refreshFolderWallpapers() {
  if (folderRequest !== undefined) return folderRequest;
  publish({ folderLoading: true });
  folderRequest = fetch(catalogPath, { cache: "no-store" })
    .then(async (response) => {
      if (!response.ok) throw new Error(`Wallpaper catalog HTTP ${response.status}`);
      const { items } = catalog.parse(await response.json());
      const seen = new Set<string>();
      const folder = items.map<FolderWallpaper>((item) => {
        const extension = extensionOf(item.name);
        if (!extension || seen.has(item.id) || item.url !== `${mediaPath}${item.id}.${extension}` || formats[extension].kind !== item.kind) {
          throw new Error("Invalid wallpaper catalog entry");
        }
        seen.add(item.id);
        return { ...item, source: "folder" };
      });
      publish({ folder, folderError: "" });
    })
    .catch(() => publish({ folderError: "无法读取壁纸目录。重新打开界面偏好可重试。" }))
    .finally(() => {
      folderRequest = undefined;
      publish({ folderLoading: false });
    });
  return folderRequest;
}

export function loadImportedWallpapers() {
  if (current.imports !== null) return;
  if (localRequest !== undefined) return localRequest;
  localRequest = readImports()
    .then((imports) => publish({ imports, localError: "" }))
    .catch(() => publish({ localError: "无法读取本机已导入的壁纸。请检查浏览器的站点存储权限。" }))
    .finally(() => { localRequest = undefined; });
  return localRequest;
}

class ImportFormatError extends Error {}

async function prepareImport(file: File): Promise<ImportedWallpaper> {
  const extension = extensionOf(file.name);
  if (!extension) throw new ImportFormatError(`「${file.name}」的格式不受支持。请选择 PNG、JPEG、WebP、AVIF、MP4 或 WebM。`);
  const { mime, kind, check } = formats[extension];
  const header = new Uint8Array(await file.slice(0, 64).arrayBuffer());
  if ((file.type && file.type !== mime) || !check(header, new TextDecoder("latin1").decode(header))) {
    throw new ImportFormatError(`「${file.name}」的内容与文件格式不匹配。`);
  }
  return { source: "local", id: crypto.randomUUID(), name: file.name, kind, blob: file.slice(0, file.size, mime) };
}

export async function importWallpapers(files: File[]) {
  const imports = await Promise.all(files.map(prepareImport));
  await writeImports((store) => { for (const item of imports) store.add(item); });
  publish({ imports: [...(current.imports ?? []), ...imports] });
  return imports;
}

export async function deleteImportedWallpaper(id: string) {
  await writeImports((store) => store.delete(id));
  publish({ imports: (current.imports ?? []).filter((item) => item.id !== id) });
}

export function wallpaperWriteError(error: unknown, action: "保存" | "删除") {
  if (error instanceof ImportFormatError) return error.message;
  if (error instanceof DOMException && error.name === "QuotaExceededError") {
    return "浏览器的壁纸存储空间不足。删除已导入的壁纸后再试。";
  }
  return `无法${action}壁纸。请检查浏览器的站点存储权限后重试。`;
}
