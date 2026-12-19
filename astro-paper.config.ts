
import { defineAstroPaperConfig } from "./src/types/config";

export default defineAstroPaperConfig({
  site: {
    url: "https://zer0ptr.github.io/enblog/",
    title: "zer0ptr's blog",
    description: "Hailin Zheng's blog",
    author: "Hailin Zheng",
    profile: "https://zer0ptr.github.io/emblog",
    ogImage: "default-og.jpg",
    lang: "en",
    timezone: "Asia/Shanghai",
    dir: "ltr",
  },
  posts: {
    perPage: 4,
    perIndex: 4,
  },
  features: {
    lightAndDarkMode: true,
    dynamicOgImage: false,
    showArchives: true,
    showBackButton: true,
    editPost: {
      enabled: true,
      url: "https://github.com/zer0ptr/enblog/edit/main/src/pages",
    },
    search: "pagefind",
    toc: true,
  },
  socials: [
    { name: "github", url: "https://github.com/zer0ptr/" },
    { name: "x", url: "https://x.com/zer0ptr" },
    { name: "linkedin", url: "https://www.linkedin.com/in/zhenghailin/" },
    { name: "mail", url: "mailto:iszhenghailin@gmail.com" },
  ],
});
