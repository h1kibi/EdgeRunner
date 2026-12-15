"use client";

import { type CSSProperties, useCallback, useEffect, useRef, useState } from "react";

import Image from "next/image";
import { usePathname, useRouter } from "next/navigation";

import { ChevronsRight } from "lucide-react";

import "./hack-transition.css";

type Identity = { name: string; avatar?: string };
const transitionEvent = "edgerunner:hack-transition";
const clips = {
  intro: "/ui-media/hacking/cp_web_intro/intro.mp4",
  idle: "/ui-media/hacking/cp_web_intro/idle.mp4",
  outro: "/ui-media/hacking/cp_web_intro/outro.mp4",
  transition: "/ui-media/hacking/transition/generic_noise_red.mp4",
};
type Clip = keyof typeof clips;
const sequence = Object.keys(clips) as Clip[];

export function startHackTransition(identity: Identity) {
  window.dispatchEvent(new CustomEvent(transitionEvent, { detail: identity }));
}

// The root layout keeps the last frame in place until the dashboard has mounted.
export function HackTransition() {
  const [identity, setIdentity] = useState<Identity | null>(null);

  useEffect(() => {
    function start(event: Event) {
      setIdentity((event as CustomEvent<Identity>).detail);
    }
    window.addEventListener(transitionEvent, start);
    return () => window.removeEventListener(transitionEvent, start);
  }, []);

  return identity && <EntrySequence identity={identity} onExit={() => setIdentity(null)} />;
}

function TransitionFragments() {
  return (
    <svg className="hack-transition__fragments" viewBox="0 0 1440 800" preserveAspectRatio="none" aria-hidden="true">
      <g>
        <path d="M-48 258H110L317 116L226 208H305L138 233L36 307H-48ZM335 157L414 101L354 153Z" />
        <path fill="var(--yellow)" d="M-18 271H96L168 224L111 271L48 278H-18ZM223 192L278 166L238 192Z" />
        <path fill="var(--cyan)" d="M14 297H94L56 301H14ZM154 251L194 221H221L189 227Z" />
      </g>
      <g>
        <path d="M940 163L1204 118L1124 166L1233 152L1043 210L1097 165ZM1250 123L1406 52L1352 101Z" />
        <path fill="var(--cyan)" d="M837 209L981 181L949 196ZM1140 139L1180 121H1230ZM1306 91L1381 64L1340 86Z" />
        <path fill="var(--yellow)" d="M995 187H1063L1018 192H982ZM1241 117L1265 105H1282Z" />
      </g>
      <g>
        <path d="M-46 557L171 490L120 536L284 505L44 601H-46ZM307 637L508 600L440 635L381 634L271 706Z" />
        <path fill="var(--cyan)" d="M-14 569H84L23 576H-14ZM249 674L362 624H405L336 638ZM468 612L514 598L486 611Z" />
        <path fill="var(--yellow)" d="M-8 597L119 550L77 580ZM355 658L398 641L373 657Z" />
      </g>
      <g>
        <path d="M1058 702L1230 576L1199 621L1474 496V561L1294 607L1348 563ZM1352 335L1474 241V293Z" />
        <path fill="var(--yellow)" d="M1181 629L1262 586L1246 602ZM1292 566L1411 517L1383 542ZM1386 310L1472 268V281Z" />
        <path fill="var(--cyan)" d="M1072 686L1113 649H1146ZM1282 615L1332 600H1386ZM1409 452H1468V456Z" />
      </g>
    </svg>
  );
}

// One percent of playback spans ten SVG units. The cuts stay fixed as the video reveals them.
const meterFragments = [
  { at: 0, body: "M0 38H40L48 32H98L80 52H28L21 56H0Z", chip: "M9 29H51L32 34H4Z" },
  { at: 8, body: "M80 52L96 35H162L147 49H117L102 55Z", chip: "M99 61L127 55H148L139 61Z" },
  { at: 15, body: "M146 51L161 38H208L221 34H298L276 49H195L184 53Z", chip: "M181 32L212 25H249L235 30Z" },
  { at: 28, body: "M274 52L293 37H357L330 55H304L311 49Z", chip: "M288 62L328 57H343L321 65Z" },
  { at: 34, body: "M332 55L356 35H378L390 39H469L450 51H382L371 55Z", chip: "M353 29L376 22H432L401 27Z" },
  { at: 45, body: "M443 54L465 36H516L495 54Z", chip: "M469 58H510L486 65H453Z" },
  { at: 50, body: "M493 54L516 36H576L588 40H659L638 51H546L530 56Z", chip: "M511 31L567 23H596L579 29Z" },
  { at: 64, body: "M631 55L652 37H748L723 52H701L675 48Z", chip: "M653 63L705 54H722L711 60Z" },
  { at: 73, body: "M721 51L744 34H804L784 53Z", chip: "M738 28L762 23H801L774 30Z" },
  { at: 79, body: "M779 56L800 37H862L880 33H926L903 50H815Z", chip: "M816 61L842 53H878L864 60Z" },
  { at: 91, body: "M902 54L924 36H973L1000 32V53H969L956 50Z", chip: "M913 30L932 24H984L955 29Z" },
];

function TransitionMeter({ progress }: { progress: number }) {
  return (
    <div className="hack-transition__meter" aria-hidden="true">
      <span style={{ "--progress": `${progress}%` } as CSSProperties}>
        <svg viewBox="0 0 1000 90" preserveAspectRatio="none">
          <path d="M0 45H1000" stroke="var(--yellow)" strokeWidth="3" />
          {meterFragments.map(({ at, body, chip }) => (
            <g key={at} data-reached={progress >= at}>
              <path d={body} fill="var(--yellow)" />
              <path d={chip} />
            </g>
          ))}
        </svg>
      </span>
      <b>{String(progress).padStart(3, "0")}%</b>
    </div>
  );
}

function EntrySequence({ identity, onExit }: { identity: Identity; onExit: () => void }) {
  const router = useRouter();
  const pathname = usePathname();
  const [reduced] = useState(() => window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  const videos = useRef<Partial<Record<Clip, HTMLVideoElement>>>({});
  const requested = useRef<Clip | null>(null);
  const [visible, setVisible] = useState<Clip | null>(reduced ? "idle" : null);
  const [leaving, setLeaving] = useState(false);
  const [failed, setFailed] = useState(false);
  const [finished, setFinished] = useState(false);
  const [progress, setProgress] = useState(0);
  const transition = visible === "transition";
  const exiting = finished && pathname.startsWith("/dashboard");

  const finish = useCallback(() => {
    requested.current = null;
    setLeaving(true);
    setFinished(true);
    setProgress(100);
    router.replace("/dashboard/");
  }, [router]);

  const play = useCallback((clip: Clip) => {
    const previous = requested.current;
    requested.current = clip;
    if (previous) videos.current[previous]?.pause();
    // Keep the paused frame visible until the next decoder actually starts.
    const video = videos.current[clip];
    if (!video) throw new Error(`Missing entry video: ${clip}`);
    void video.play().catch(() => {
      if (requested.current === clip) setFailed(true);
    });
  }, []);

  useEffect(() => {
    if (failed) finish();
  }, [failed, finish]);

  const advance = useCallback(() => {
    if (finished) return;
    if (reduced || failed) {
      finish();
      return;
    }
    if (requested.current !== "intro" && requested.current !== "idle") return;
    setLeaving(true);
    play("outro");
  }, [failed, finish, finished, play, reduced]);

  useEffect(() => {
    router.prefetch("/dashboard/");
  }, [router]);

  useEffect(() => {
    if (!reduced) play("intro");
    const players = videos.current;
    return () => {
      requested.current = null;
      for (const video of Object.values(players)) video.pause();
    };
  }, [play, reduced]);

  useEffect(() => {
    function handleSpace(event: KeyboardEvent) {
      if (event.code !== "Space" || event.altKey || event.ctrlKey || event.metaKey || event.isComposing) return;
      event.preventDefault();
      if (!event.repeat) advance();
    }
    window.addEventListener("keydown", handleSpace, true);
    return () => window.removeEventListener("keydown", handleSpace, true);
  }, [advance]);

  useEffect(() => {
    const video = videos.current.transition;
    if (!transition || !video || failed || finished) return;
    let frame: number;
    function syncMeter(media: HTMLVideoElement) {
      setProgress(Math.min(99, Math.floor((media.currentTime / media.duration) * 100)));
      frame = requestAnimationFrame(() => syncMeter(media));
    }
    syncMeter(video);
    return () => cancelAnimationFrame(frame);
  }, [transition, failed, finished]);

  function ended(clip: Clip) {
    if (requested.current !== clip) return;
    if (clip === "intro") play("idle");
    if (clip === "outro") play("transition");
    if (clip === "transition") finish();
  }

  return (
    <div
      className="entry-sequence"
      data-entry-ready={!transition || undefined}
      data-hack-transition={transition || undefined}
      data-phase={exiting ? "exit" : visible ?? "loading"}
      onAnimationEnd={(event) => {
        if (exiting && event.target === event.currentTarget) onExit();
      }}
    >
      {sequence.map((clip) => (
        <video
          key={clip}
          ref={(element) => {
            if (element) videos.current[clip] = element;
          }}
          data-clip={clip}
          data-visible={visible === clip}
          aria-hidden="true"
          src={clips[clip]}
          muted
          playsInline
          loop={clip === "idle"}
          preload={reduced && clip !== "idle" ? "none" : "auto"}
          onPlaying={() => {
            if (requested.current === clip) setVisible(clip);
          }}
          onEnded={() => ended(clip)}
          onError={() => {
            if (requested.current === clip) setFailed(true);
          }}
        />
      ))}
      {(!leaving || failed) && !finished && (
        <div className="entry-start">
          <div className="entry-identity">
            {identity.avatar && <Image src={identity.avatar} alt="" width={48} height={48} />}
            {identity.name}
          </div>
          {failed && <p role="alert">入场视频无法播放</p>}
          <button type="button" aria-keyshortcuts="Space" onClick={advance}>
            <kbd>SPACE</kbd>
            <span>{failed ? "进入来生" : "Hacking"}</span>
            <ChevronsRight aria-hidden="true" />
          </button>
        </div>
      )}
      {transition && !failed && (
        <div className="hack-transition" role="status" aria-label="Hacking">
          <TransitionFragments />
          <div className="hack-transition__scan" aria-hidden="true" />
          <div className="hack-transition__core">
            <p className="hack-transition__title" data-text="Hacking">
              Hacking
            </p>
            <TransitionMeter progress={progress} />
          </div>
        </div>
      )}
    </div>
  );
}
