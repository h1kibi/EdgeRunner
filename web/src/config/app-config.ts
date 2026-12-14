import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "EdgeRunner",
  version: packageJson.version,
  copyright: `© ${currentYear}, EdgeRunner.`,
  meta: {
    title: "EdgeRunner — 自主渗透测试控制台",
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
