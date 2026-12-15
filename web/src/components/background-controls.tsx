"use client";

import { type CSSProperties, useEffect, useId, useState, useSyncExternalStore } from "react";

import { usePathname } from "next/navigation";

import { Film, ImageIcon, Upload } from "lucide-react";

import {
  deleteImportedWallpaper,
  getServerWallpaperSnapshot,
  getWallpaperSnapshot,
  importWallpapers,
  loadImportedWallpapers,
  refreshFolderWallpapers,
  reportWallpaperPlaybackError,
  subscribeToWallpapers,
  WALLPAPER_ACCEPT,
  type WallpaperSelection,
  wallpaperWriteError,
} from "./wallpaper-library";
import "./ambient-background.css";

const presets = [
  { id: "city", label: "霓虹都市" },
  { id: "orbit", label: "午夜轨道" },
] as const;

type Preset = (typeof presets)[number]["id"];
type Motion = "system" | "on" | "paused";
type Preferences = {
  preset: Preset;
  motion: Motion;
  rotate: boolean;
  dim: number;
  gradient: number;
  transparency: number;
  selection: WallpaperSelection | null;
};

const key = "artex.neon.background.v1";
const change = "artex:background-change";
const restart = "artex:background-restart-rotation";
const defaults: Preferences = {
  preset: "city",
  motion: "system",
  rotate: false,
  dim: 20,
  gradient: 26,
  transparency: 58,
  selection: null,
};

function subscribe(listener: () => void) {
  window.addEventListener(change, listener);
  window.addEventListener("storage", listener);
  return () => {
    window.removeEventListener(change, listener);
    window.removeEventListener("storage", listener);
  };
}

function getPreferencesSnapshot() {
  return localStorage.getItem(key);
}

function getServerSnapshot() {
  return null;
}

function readPercent(input: string | undefined, fallback: number) {
  return input && /^(?:[0-9]|[1-9][0-9]|100)$/.test(input) ? Number(input) : fallback;
}

function readPreferences(value: string | null): Preferences {
  if (!value) return defaults;

  const [preset, motion, rotate, dim, gradient, transparency, sourceAndId] = value.split("|");
  const [source, id] = sourceAndId?.split(":") ?? [];
  return {
    // Load the supplied wallpaper on the first visit after upgrading the preview.
    preset: transparency !== undefined && (preset === "city" || preset === "orbit") ? preset : defaults.preset,
    motion: motion === "on" || motion === "paused" ? motion : "system",
    rotate: rotate === "1",
    dim: readPercent(dim, defaults.dim),
    gradient: readPercent(gradient, defaults.gradient),
    transparency: readPercent(transparency, defaults.transparency),
    selection: (source === "folder" || source === "local") && id && /^[a-f\d-]+$/.test(id) ? { source, id } : null,
  };
}

function updatePreferences(patch: Partial<Preferences>) {
  const { preset, motion, rotate, dim, gradient, transparency, selection } = {
    ...readPreferences(getPreferencesSnapshot()),
    ...patch,
  };
  const sourceAndId = selection ? `${selection.source}:${selection.id}` : "";
  localStorage.setItem(key, [preset, motion, rotate ? "1" : "0", dim, gradient, transparency, sourceAndId].join("|"));
  window.dispatchEvent(new Event(change));
}

function usePreferences() {
  return readPreferences(useSyncExternalStore(subscribe, getPreferencesSnapshot, getServerSnapshot));
}

function useWallpapers() {
  return useSyncExternalStore(subscribeToWallpapers, getWallpaperSnapshot, getServerWallpaperSnapshot);
}

function useMedia(selection: WallpaperSelection | null) {
  const { folder, imports } = useWallpapers();
  const local = selection?.source === "local" ? imports?.find((item) => item.id === selection.id) : undefined;
  const [object, setObject] = useState<{ blob: Blob; url: string } | null>(null);

  useEffect(() => {
    if (!local) {
      setObject(null);
      return;
    }
    const url = URL.createObjectURL(local.blob);
    setObject({ blob: local.blob, url });
    return () => URL.revokeObjectURL(url);
  }, [local]);

  if (selection?.source === "folder") return folder.find((item) => item.id === selection.id);
  if (local && object?.blob === local.blob) return { ...local, url: object.url };
}

const motionQuery = "(prefers-reduced-motion: reduce)";

function subscribeMotion(listener: () => void) {
  const query = window.matchMedia(motionQuery);
  query.addEventListener("change", listener);
  return () => query.removeEventListener("change", listener);
}

function getReducedMotion() {
  return window.matchMedia(motionQuery).matches;
}

function getServerMotion() {
  return true;
}

export function AmbientBackground() {
  const pathname = usePathname();
  if (pathname.startsWith("/login") || pathname.startsWith("/setup")) return null;
  return <DesktopBackground />;
}

function DesktopBackground() {
  const { preset, motion, rotate, dim, gradient, transparency, selection } = usePreferences();
  const { folder, folderLoading } = useWallpapers();
  const media = useMedia(selection);
  const reducedMotion = useSyncExternalStore(subscribeMotion, getReducedMotion, getServerMotion);
  const [defaultWallpaperResolved, setDefaultWallpaperResolved] = useState(false);
  const [rotationStep, setRotationStep] = useState(0);
  const motionEnabled = motion === "on" || (motion === "system" && !reducedMotion);
  const rotationEnabled = rotate && motionEnabled && selection === null;
  const startIndex = presets.findIndex(({ id }) => id === preset);
  const selectedPreset = selection && !media ? defaults.preset : preset;
  const activePreset = rotationEnabled ? presets[(startIndex + rotationStep) % presets.length].id : selectedPreset;
  const selectedVideo = media?.kind === "video" ? media.url : null;
  const videoUrl = selectedVideo;
  const selectedOrigin = media?.source === "local" ? "upload" : media?.source;

  useEffect(() => {
    void refreshFolderWallpapers();
    void loadImportedWallpapers();
  }, []);

  useEffect(() => {
    if (defaultWallpaperResolved || folderLoading || folder.length === 0) return;
    if (!readPreferences(getPreferencesSnapshot()).selection) {
      updatePreferences({ selection: { source: "folder", id: folder[0].id } });
    }
    setDefaultWallpaperResolved(true);
  }, [defaultWallpaperResolved, folder, folderLoading]);

  useEffect(() => {
    document.documentElement.style.setProperty("--edgerunner-panel-opacity", `${100 - transparency}%`);
  }, [transparency]);

  useEffect(() => {
    function reset() {
      localStorage.removeItem(key);
      const first = folder[0];
      if (first) {
        updatePreferences({ selection: { source: "folder", id: first.id } });
      } else {
        window.dispatchEvent(new Event(change));
      }
      setDefaultWallpaperResolved(folder.length > 0);
      setRotationStep(0);
    }
    window.addEventListener("artex:reset-background", reset);
    return () => window.removeEventListener("artex:reset-background", reset);
  }, [folder]);

  useEffect(() => {
    if (!rotationEnabled) return;
    let timer: number | undefined;
    function startRotation() {
      window.clearInterval(timer);
      setRotationStep(0);
      timer = window.setInterval(() => setRotationStep((step) => step + 1), 30_000);
    }
    startRotation();
    window.addEventListener(restart, startRotation);
    return () => {
      window.removeEventListener(restart, startRotation);
      window.clearInterval(timer);
    };
  }, [rotationEnabled]);

  const styles = { "--art-wall-dim": dim / 100, "--art-wall-gradient": gradient / 100 } as CSSProperties;

  return (
    <div
      className="artex-ambient"
      data-art-background
      data-preset={activePreset}
      data-motion={motion}
      data-animating={motionEnabled}
      data-rotating={rotationEnabled}
      data-media={media?.kind ?? "none"}
      data-media-origin={selectedOrigin ?? "preset"}
      data-wallpaper-active={media?.id}
      style={styles}
      aria-hidden="true"
    >
      <div className="artex-ambient__city" />
      <div className="artex-ambient__orbit" />
      {media?.kind === "image" && (
        // The browser decodes the original Blob or same-origin catalog image.
        // biome-ignore lint/performance/noImgElement: The source can be an object URL.
        <img
          className="artex-ambient__upload"
          key={media.url}
          src={media.url}
          alt=""
          onLoad={() => reportWallpaperPlaybackError(media.id, false)}
          onError={() => reportWallpaperPlaybackError(media.id, true)}
        />
      )}
      {videoUrl && (
        // Motion changes replace the element, so pausing also removes its autoplay state.
        <video
          className="artex-ambient__upload"
          key={`${videoUrl}:${motionEnabled}`}
          src={videoUrl}
          autoPlay={motionEnabled}
          muted
          playsInline
          loop
          preload={motionEnabled ? "auto" : "metadata"}
          onLoadedData={media ? () => reportWallpaperPlaybackError(media.id, false) : undefined}
          onError={media ? () => reportWallpaperPlaybackError(media.id, true) : undefined}
        />
      )}
      <div className="artex-ambient__glow" />
      <div className="artex-ambient__wash" />
      <div className="artex-ambient__shade" />
    </div>
  );
}

export function BackgroundControls() {
  const { preset, motion, rotate, dim, gradient, transparency, selection } = usePreferences();
  const { folder, imports, folderLoading, folderError, localError, playbackError } = useWallpapers();
  const inputId = useId();
  const [writeError, setWriteError] = useState("");
  const [writing, setWriting] = useState<"saving" | "deleting" | null>(null);
  const items = [...folder, ...(imports ?? [])];

  useEffect(() => {
    void refreshFolderWallpapers();
    void loadImportedWallpapers();
  }, []);

  function restartRotation() {
    window.dispatchEvent(new Event(restart));
  }

  function choosePreset(nextPreset: Preset) {
    setWriteError("");
    updatePreferences({ preset: nextPreset, selection: null });
    restartRotation();
  }

  function chooseWallpaper({ id, source }: WallpaperSelection) {
    updatePreferences({ selection: { id, source } });
    restartRotation();
  }

  async function importFiles(files: File[]) {
    if (files.length === 0) return;
    setWriteError("");
    setWriting("saving");
    try {
      const saved = await importWallpapers(files);
      chooseWallpaper(saved[saved.length - 1]);
    } catch (error) {
      setWriteError(wallpaperWriteError(error, "保存"));
    } finally {
      setWriting(null);
    }
  }

  async function deleteWallpaper(id: string) {
    setWriteError("");
    setWriting("deleting");
    try {
      await deleteImportedWallpaper(id);
      const active = readPreferences(getPreferencesSnapshot()).selection;
      if (active?.source === "local" && active.id === id) choosePreset(defaults.preset);
    } catch (error) {
      setWriteError(wallpaperWriteError(error, "删除"));
    } finally {
      setWriting(null);
    }
  }

  return (
    <section className="artex-background-settings" data-art-background-controls>
      <h3>桌面背景</h3>
      <fieldset className="artex-background-settings__presets" aria-label="背景预设">
        {presets.map(({ id, label }) => (
          <button
            type="button"
            key={id}
            data-art-preset={id}
            aria-pressed={selection === null && preset === id}
            onClick={() => choosePreset(id)}
          >
            <span aria-hidden="true" />
            {label}
          </button>
        ))}
      </fieldset>
      <div className="artex-background-settings__library" data-wallpaper-library>
        <div className="artex-background-settings__local">
          <input
            type="file"
            id={inputId}
            data-art-file
            accept={WALLPAPER_ACCEPT}
            multiple
            disabled={writing !== null || imports === null}
            onChange={(event) => {
              const files = Array.from(event.target.files ?? []);
              event.target.value = "";
              void importFiles(files);
            }}
          />
          <label htmlFor={inputId}>
            <Upload aria-hidden="true" />
            {writing === "saving" ? "正在保存" : "导入本地壁纸"}
          </label>
        </div>
        {items.length > 0 && (
          <ul className="artex-background-settings__wallpapers" aria-label="壁纸库">
            {items.map((item) => (
              <li key={`${item.source}:${item.id}`}>
                <button
                  type="button"
                  data-wallpaper-item
                  data-source={item.source}
                  data-wallpaper-id={item.id}
                  data-kind={item.kind}
                  aria-pressed={selection?.source === item.source && selection.id === item.id}
                  title={item.name}
                  onClick={() => chooseWallpaper(item)}
                >
                  {item.kind === "image" ? <ImageIcon aria-hidden="true" /> : <Film aria-hidden="true" />}
                  <span className="artex-background-settings__wallpaper-name">{item.name}</span>
                  <span className="artex-background-settings__wallpaper-folder">
                    {item.source === "folder" ? item.folder || "目录" : "已导入"}
                  </span>
                </button>
                {item.source === "local" && (
                  <button
                    type="button"
                    className="artex-background-settings__wallpaper-delete"
                    data-wallpaper-delete={item.id}
                    aria-label={`删除 ${item.name}`}
                    disabled={writing !== null}
                    onClick={() => void deleteWallpaper(item.id)}
                  >
                    删除
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {folderLoading && items.length === 0 && <p role="status">正在读取壁纸目录</p>}
        {!folderLoading && !folderError && items.length === 0 && <p>壁纸库暂无文件</p>}
        {folderError && <p role="alert">{folderError}</p>}
        {localError && <p role="alert">{localError}</p>}
        {writeError && <p role="alert">{writeError}</p>}
        {selection && playbackError === selection.id && (
          <p role="alert">浏览器无法显示所选壁纸，请检查文件或选用其他壁纸。</p>
        )}
      </div>
      <label className="artex-background-settings__range">
        <span>
          主面板透明度 <span aria-hidden="true">{transparency}%</span>
        </span>
        <input
          type="range"
          min="0"
          max="100"
          value={transparency}
          data-art-panel-transparency
          onChange={(event) => updatePreferences({ transparency: event.target.valueAsNumber })}
        />
      </label>
      <label className="artex-background-settings__row">
        自动轮换
        <input
          type="checkbox"
          role="switch"
          aria-checked={rotate}
          data-art-rotate
          checked={rotate}
          disabled={selection !== null}
          onChange={(event) => {
            updatePreferences({ rotate: event.target.checked });
            restartRotation();
          }}
        />
      </label>
      <label className="artex-background-settings__row">
        动态效果
        <select
          data-art-motion
          value={motion}
          onChange={(event) => {
            const nextMotion = event.target.value;
            if (nextMotion === "system" || nextMotion === "on" || nextMotion === "paused") {
              updatePreferences({ motion: nextMotion });
              restartRotation();
            }
          }}
        >
          <option value="system">跟随系统</option>
          <option value="on">播放</option>
          <option value="paused">暂停</option>
        </select>
      </label>
      <label className="artex-background-settings__range">
        <span>
          背景压暗 <span aria-hidden="true">{dim}%</span>
        </span>
        <input
          type="range"
          min="0"
          max="100"
          value={dim}
          data-art-dim
          onChange={(event) => updatePreferences({ dim: event.target.valueAsNumber })}
        />
      </label>
      <label className="artex-background-settings__range">
        <span>
          渐变强度 <span aria-hidden="true">{gradient}%</span>
        </span>
        <input
          type="range"
          min="0"
          max="100"
          value={gradient}
          data-art-gradient
          onChange={(event) => updatePreferences({ gradient: event.target.valueAsNumber })}
        />
      </label>
    </section>
  );
}
