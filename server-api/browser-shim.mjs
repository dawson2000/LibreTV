// js/ 下的模块是给浏览器写的，加载时会往 window 上挂东西。这里先准备一个空的 window，
// 等它们加载完（见 shared.mjs）立刻拿走结果并清除，不让其他库误以为自己在浏览器里。
globalThis.window = { sites: {}, extendAPISites(sites) { Object.assign(this.sites, sites); } };
