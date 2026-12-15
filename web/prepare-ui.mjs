import { createHash } from "node:crypto";
import { copyFile, mkdir, readdir, unlink, writeFile } from "node:fs/promises";
import { extname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL(".", import.meta.url));
const source = join(web, "uifile");
const output = join(web, process.argv.includes("--static") ? "out" : "public", "ui-media");
const images = new Set([".png", ".jpg", ".jpeg", ".webp", ".avif"]);
const videos = new Set([".mp4", ".webm"]);
const byName = new Intl.Collator("zh-CN");

async function exportLibrary(folder, withVideos) {
  const destination = join(output, folder);
  await mkdir(destination, { recursive: true });
  const items = [];
  const files = new Set();

  async function scan(parent) {
    const directory = join(source, folder, parent);
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const relative = posix.join(parent, entry.name);
      if (entry.isDirectory()) {
        await scan(relative);
        continue;
      }
      const ext = extname(entry.name).toLowerCase();
      if (!entry.isFile() || !(images.has(ext) || (withVideos && videos.has(ext)))) continue;

      // Keep the preview's path-based IDs so previously chosen wallpapers still resolve.
      const id = createHash("sha256").update(relative).digest("hex");
      const file = id + ext;
      await copyFile(join(directory, entry.name), join(destination, file));
      files.add(file);
      items.push({
        id,
        name: entry.name,
        folder: parent,
        kind: images.has(ext) ? "image" : "video",
        url: `/ui-media/${folder}/${file}`,
      });
    }
  }

  await scan("");
  items.sort((a, b) => byName.compare(a.folder, b.folder) || byName.compare(a.name, b.name));
  await writeFile(join(destination, "library.json"), JSON.stringify({ items }));
  for (const file of await readdir(destination)) {
    if (/^[a-f0-9]{64}\.(png|jpe?g|webp|avif|mp4|webm)$/.test(file) && !files.has(file)) {
      await unlink(join(destination, file));
    }
  }
  return items.length;
}

const login = await exportLibrary("login", false);
const backgrounds = await exportLibrary("background", true);
const assets = [
  "icon/user/David.png",
  "icon/user/Lucy.png",
  "icon/user/Rebecca.png",
  "hacking/cp_web_intro/intro.mp4",
  "hacking/cp_web_intro/idle.mp4",
  "hacking/cp_web_intro/outro.mp4",
  "hacking/transition/generic_noise_red.mp4",
];
for (const asset of assets) {
  await mkdir(join(output, posix.dirname(asset)), { recursive: true });
  await copyFile(join(source, asset), join(output, asset));
}
console.log(`EdgeRunner · ${login} 张登录背景，${backgrounds} 个桌面背景，${assets.length} 个头像与入场素材`);
