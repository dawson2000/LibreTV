/**
 * 代理请求鉴权模块
 * 代理鉴权已迁移为同源 HttpOnly 会话 Cookie，不在 URL 或 localStorage 中保存密码或哈希。
 */

/**
 * 查询当前同源会话状态
 */
async function checkSession() {
    try {
        const response = await fetch('/api/auth/status', {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store'
        });
        if (!response.ok) {
            return { configured: false, authenticated: false, error: true };
        }
        const data = await response.json();
        return {
            configured: Boolean(data?.configured),
            authenticated: Boolean(data?.authenticated)
        };
    } catch (error) {
        console.error('检查代理会话状态失败:', error);
        return { configured: false, authenticated: false, error: true };
    }
}

/**
 * 保留异步签名以兼容现有调用方；同源请求自动携带 HttpOnly Cookie，不再拼接 ?auth= 参数。
 */
async function addAuthToProxyUrl(url) {
    return url;
}

/**
 * 清理旧版本遗留的本地鉴权缓存键
 */
function clearAuthCache() {
    try {
        localStorage.removeItem('proxyAuthHash');
        localStorage.removeItem('passwordHash');
        localStorage.removeItem('userPassword');
    } catch {
        // 忽略存储不可用场景
    }
}

window.ProxyAuth = {
    addAuthToProxyUrl,
    checkSession,
    clearAuthCache,
    getPasswordHash: async () => null,
    validateProxyAuth: () => false
};
