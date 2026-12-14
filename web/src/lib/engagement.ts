import type { EngagementType } from "@/lib/types";

// 任务创建时由操作者显式选择授权模式，详情页沿用同一份文案展示。
export const ENGAGEMENT_OPTIONS: { value: EngagementType; label: string }[] = [
  { value: "benchmark", label: "靶场 / 演练" },
  { value: "src", label: "外部众测" },
  { value: "internal", label: "内网 / 客户授权" },
  { value: "ad", label: "域环境（AD）" },
  { value: "cloud", label: "云环境" },
  { value: "mobile", label: "移动应用" },
  { value: "binary", label: "二进制 / 逆向" },
  { value: "whitebox", label: "白盒源码" },
];

export const ENGAGEMENT_LABEL = Object.fromEntries(
  ENGAGEMENT_OPTIONS.map((option) => [option.value, option.label]),
) as Record<EngagementType, string>;
