import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();
const name = "Edgerunner";

export const APP_CONFIG = {
  name,
  titleIcon: "/icons/moon-city.png",
  version: packageJson.version,
  copyright: `© ${currentYear} ${name} 项目作者及贡献者`,
  meta: {
    title: `${name} -- 没有无价的秘密`,
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
