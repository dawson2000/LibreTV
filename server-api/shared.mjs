// 与网页共用的资源站列表、去广告、分类与豆瓣筛选规则：只维护一份，网页改了 API 跟着变。
// import 的顺序不能变：shim 必须最先执行。
import './browser-shim.mjs';
import '../js/customer_site.js';
import '../js/hls-ad-filter.js';
import '../js/search-filter.js';
import '../js/douban-filter.js';

const { sites, HlsAdFilter, SearchFilter, DoubanFilter } = globalThis.window;
delete globalThis.window;

export { HlsAdFilter, SearchFilter, DoubanFilter };

// 成人源不进 API
export const SITES = Object.fromEntries(Object.entries(sites).filter(([, site]) => !site.adult));
