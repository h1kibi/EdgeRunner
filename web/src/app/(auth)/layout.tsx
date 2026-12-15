"use client";

import { type ReactNode, useEffect, useState } from "react";

import Image from "next/image";

import { APP_CONFIG } from "@/config/app-config";

import "./login/login.css";

type Backdrop = { id: string; kind: "image" | "video"; url: string };
const backdropMemory = "edgerunner:login-backdrop";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  const [image, setImage] = useState<Backdrop | null>(null);
  const [imageError, setImageError] = useState(false);

  // Keep the same full-resolution image when login redirects to first-time setup.
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    fetch("/ui-media/login/library.json", { cache: "no-store", signal })
      .then((response) => {
        if (!response.ok) throw new Error(`Login backdrop catalog returned ${response.status}`);
        return response.json() as Promise<{ items: Backdrop[] }>;
      })
      .then(({ items }) => {
        if (signal.aborted) return;
        const images = items.filter((item) => item.kind === "image");
        if (!images.length) return;
        const previous = sessionStorage.getItem(backdropMemory);
        const candidates = images.length > 1 ? images.filter((item) => item.id !== previous) : images;
        const next = candidates[Math.floor(Math.random() * candidates.length)];
        sessionStorage.setItem(backdropMemory, next.id);
        setImage(next);
      })
      .catch(() => {
        if (!signal.aborted) setImageError(true);
      });
    return () => controller.abort();
  }, []);

  return (
    <main className="entry-screen" data-background-id={image?.id}>
      <div className="entry-backdrop" aria-hidden="true" data-login-backdrop data-background-id={image?.id}>
        {image && (
          // biome-ignore lint/performance/noImgElement: The runtime catalog points to original static images.
          <img
            src={image.url}
            alt=""
            decoding="async"
            fetchPriority="high"
            draggable={false}
            onError={() => setImageError(true)}
          />
        )}
        <span className="entry-backdrop__scan" />
        <span className="entry-backdrop__flare" />
        <span className="entry-backdrop__vignette" />
      </div>
      <h1 className="entry-mark">
        <Image src="/edgerunner.svg" alt={APP_CONFIG.name} width={730} height={116} loading="eager" />
      </h1>
      {children}
      {imageError && (
        <p className="entry-art-error" role="alert">
          无法加载背景图片
        </p>
      )}
    </main>
  );
}
