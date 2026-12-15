"use client";

import { useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { APP_CONFIG } from "@/config/app-config";

const previousPhraseKey = "edgerunner.title.previous";
const phrases = [
  "燃尽之前，绝不止步",
  "越过边界，直至来生",
  "夜之城没有明天",
  "以血肉之躯，对抗钢铁世界",
  "命运之外，自由之上",
  "我们从不属于这座城市",
  "在世界的边缘燃烧",
  "生命有限，传奇永存",
  "不做时代的囚徒",
  "义体有极限，梦想没有",
  "每一份委托，都是传奇的开端",
  "欢迎来到来生",
  "在这里，传奇以名字计价",
  "以声望入场，以传奇退场",
  "没有无价的秘密",
  "夜幕之下，交易永不停止",
  "今夜，为传奇举杯",
  "委托已至，命运待定",
  "你的名字，下一杯酒",
  "夜之城的传奇中转站",
  "夜之城只有一条值得走的路，那就是通往来生的路。",
  "我会亲自带你去月球，这是我的承诺。",
];

export function TabTitle() {
  const pathname = usePathname();
  const [title, setTitle] = useState(APP_CONFIG.meta.title);
  useEffect(() => {
    if (!pathname) return;
    const previous = sessionStorage.getItem(previousPhraseKey);
    const choices = phrases.filter((phrase) => phrase !== previous);
    const phrase = choices[Math.floor(Math.random() * choices.length)];
    sessionStorage.setItem(previousPhraseKey, phrase);
    setTitle(`${APP_CONFIG.name} -- ${phrase}`);
  }, [pathname]);
  return <title>{title}</title>;
}
