// 密码保护功能（基于服务器端 HttpOnly 会话 Cookie）

let sessionVerified = null;
let adminSessionVerified = null;
let passwordModalMode = 'site';
let pendingAdminCallback = null;
let authExpiredHandling = false;
const ADMIN_PASSWORD_STORAGE_KEY = 'adminPasswordVerified';
let authStatusCheckFailed = false;
let lastAuthState = { ready: false, configured: false, authenticated: false, error: false, allowed: false };
let resolvePasswordReady = null;
let passwordReadyResolved = false;
let activeInitPromise = null;
const passwordReadyPromise = new Promise(resolve => {
    resolvePasswordReady = () => {
        if (!passwordReadyResolved) {
            passwordReadyResolved = true;
            resolve();
        }
    };
});

function waitForPasswordReady() {
    return passwordReadyPromise;
}

function getAuthState() {
    return { ...lastAuthState };
}

function isAuthReadyForApp() {
    if (isPasswordRequired()) return false;
    if (isPasswordProtected() && !isPasswordVerified()) return false;
    return true;
}

function emitAuthReady() {
    const allowed = isAuthReadyForApp();
    lastAuthState = {
        ready: true,
        configured: isPasswordProtected(),
        authenticated: isPasswordVerified(),
        error: authStatusCheckFailed,
        allowed
    };
    if (typeof CustomEvent === 'function' && typeof document !== 'undefined' && typeof document.dispatchEvent === 'function') {
        document.dispatchEvent(new CustomEvent('authReady', { detail: { ...lastAuthState } }));
    }
}

async function checkSession() {
    try {
        const response = await fetch('/api/auth/status', {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store'
        });
        if (!response.ok) {
            return { error: true, status: response.status };
        }
        return await response.json();
    } catch {
        return { error: true };
    }
}

function handleAuthExpired() {
    if (authExpiredHandling) return;
    authExpiredHandling = true;
    try {
        clearSessionVerified();
        clearAdminSessionVerified();
        showPasswordModal();
    } finally {
        setTimeout(() => {
            authExpiredHandling = false;
        }, 1000);
    }
}

function isLegacyPasswordHash(value) {
    return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value) && !/^0+$/.test(value);
}

function getPasswordStorageKey() {
    return (typeof PASSWORD_CONFIG !== 'undefined' && PASSWORD_CONFIG.localStorageKey)
        || window.PASSWORD_CONFIG?.localStorageKey
        || 'passwordVerified';
}

function getPasswordVerificationTTL() {
    return (typeof PASSWORD_CONFIG !== 'undefined' && PASSWORD_CONFIG.verificationTTL)
        || window.PASSWORD_CONFIG?.verificationTTL
        || (7 * 24 * 60 * 60 * 1000);
}

function clearLegacyPasswordStorage() {
    try {
        localStorage.removeItem('userPassword');
        localStorage.removeItem('passwordHash');
        localStorage.removeItem('proxyAuthHash');
    } catch {
        // 忽略存储不可用场景
    }
}

function markSessionVerified() {
    sessionVerified = true;
    clearLegacyPasswordStorage();
    try {
        localStorage.setItem(getPasswordStorageKey(), JSON.stringify({
            verified: true,
            timestamp: Date.now()
        }));
    } catch {
        // 忽略存储不可用场景
    }
}

function clearSessionVerified() {
    sessionVerified = false;
    clearLegacyPasswordStorage();
    try {
        localStorage.removeItem(getPasswordStorageKey());
    } catch {
        // 忽略存储不可用场景
    }
}

function markAdminSessionVerified() {
    adminSessionVerified = true;
    try {
        localStorage.setItem(ADMIN_PASSWORD_STORAGE_KEY, JSON.stringify({
            verified: true,
            timestamp: Date.now()
        }));
    } catch {
        // 忽略存储不可用场景
    }
}

function clearAdminSessionVerified() {
    adminSessionVerified = false;
    try {
        localStorage.removeItem(ADMIN_PASSWORD_STORAGE_KEY);
    } catch {
        // 忽略存储不可用场景
    }
}

function isAdminPasswordProtected() {
    return Boolean(window.__ENV__?.ADMIN_PASSWORD_PROTECTED === true);
}

function isAdminPasswordVerified() {
    if (!isAdminPasswordProtected()) return true;
    if (adminSessionVerified === true) return true;
    if (adminSessionVerified === false) return false;
    try {
        const stored = localStorage.getItem(ADMIN_PASSWORD_STORAGE_KEY);
        if (!stored) return false;
        const parsed = JSON.parse(stored);
        if (!parsed || parsed.verified !== true || typeof parsed.timestamp !== 'number') {
            return false;
        }
        return Date.now() - parsed.timestamp < getPasswordVerificationTTL();
    } catch {
        return false;
    }
}

function getPasswordModalMode() {
    return passwordModalMode;
}

async function verifyAdminPassword(password) {
    try {
        const response = await fetch('/api/auth/admin-login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ password })
        });
        if (response.ok) {
            markAdminSessionVerified();
            return { ok: true };
        }
        if (response.status === 401) {
            const payload = await response.json().catch(() => null);
            if (payload?.code === 'session_required') {
                handleAuthExpired();
                return { ok: false, sessionExpired: true };
            }
        }
        clearAdminSessionVerified();
        return { ok: false };
    } catch (error) {
        console.error('验证设置密码时出错:', error);
        return { ok: false };
    }
}

/**
 * 检查是否设置了密码保护
 */
function isPasswordProtected() {
    const env = window.__ENV__;
    if (!env) return false;
    if (env.PASSWORD_PROTECTED === true) return true;
    return isLegacyPasswordHash(env.PASSWORD);
}

/**
 * 检查是否强制要求设置密码
 */
function isPasswordRequired() {
    return !isPasswordProtected();
}

/**
 * 强制密码保护检查 - 防止绕过
 */
function ensurePasswordProtection() {
    if (isPasswordRequired()) {
        showPasswordModal();
        throw new Error('Password protection is required');
    }
    if (isPasswordProtected() && !isPasswordVerified()) {
        showPasswordModal();
        throw new Error('Password verification required');
    }
    return true;
}

/**
 * 通过后端会话接口验证密码（不保存密码或哈希）
 */
async function verifyPassword(password, { emitEvent = true } = {}) {
    try {
        const response = await fetch('/api/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ password })
        });
        if (response.ok) {
            authStatusCheckFailed = false;
            markSessionVerified();
            if (emitEvent) emitAuthReady();
            return true;
        }
        clearSessionVerified();
        return false;
    } catch (error) {
        console.error('验证密码时出错:', error);
        return false;
    }
}

/**
 * 检查当前会话是否已验证
 */
function isPasswordVerified() {
    try {
        if (!isPasswordProtected()) return false;
        if (sessionVerified === true) return true;
        if (sessionVerified === false) return false;

        const stored = localStorage.getItem(getPasswordStorageKey());
        if (!stored) return false;

        const parsed = JSON.parse(stored);
        if (!parsed || parsed.verified !== true || typeof parsed.timestamp !== 'number') {
            return false;
        }
        if (parsed.passwordHash) {
            return false;
        }
        return Date.now() - parsed.timestamp < getPasswordVerificationTTL();
    } catch (error) {
        console.error('检查密码验证状态时出错:', error);
        return false;
    }
}

function clearSensitiveViewsForLogout() {
    window.cancelActiveSearch?.();
    document.getElementById('settingsPanel')?.classList.remove('show');
    document.getElementById('historyPanel')?.classList.remove('show');

    const modal = document.getElementById('modal');
    if (modal) {
        modal.classList.add('hidden');
        const modalContent = document.getElementById('modalContent');
        if (modalContent) modalContent.innerHTML = '';
    }

    const results = document.getElementById('results');
    if (results) results.innerHTML = '';
    document.getElementById('resultsArea')?.classList.add('hidden');

    const filterBar = document.getElementById('searchFilterBar');
    if (filterBar) {
        filterBar.hidden = true;
        filterBar.innerHTML = '';
    }

    const historyList = document.getElementById('historyList');
    if (historyList) historyList.innerHTML = '';
    const continueWatching = document.getElementById('continueWatching');
    if (continueWatching) continueWatching.classList.add('hidden');
    const continueList = document.getElementById('continueWatchingList');
    if (continueList) continueList.innerHTML = '';
    const watchLater = document.getElementById('watchLater');
    if (watchLater) watchLater.classList.add('hidden');
    const watchLaterList = document.getElementById('watchLaterList');
    if (watchLaterList) watchLaterList.innerHTML = '';
    const recentSearches = document.getElementById('recentSearches');
    if (recentSearches) recentSearches.innerHTML = '';

    const doubanArea = document.getElementById('doubanArea');
    if (doubanArea) doubanArea.classList.add('hidden');
    const doubanResults = document.getElementById('douban-results');
    if (doubanResults) doubanResults.innerHTML = '';
}

/**
 * 退出登录并清除会话 Cookie
 */
async function logoutPassword(options = {}) {
    const showModal = options?.showModal !== false;
    try {
        await fetch('/api/auth/logout', {
            method: 'POST',
            credentials: 'same-origin'
        });
    } catch (error) {
        console.error('退出登录时出错:', error);
    } finally {
        clearSessionVerified();
        clearAdminSessionVerified();
        clearSensitiveViewsForLogout();
        lastAuthState = { ...lastAuthState, authenticated: false, allowed: false };
        if (showModal) {
            showPasswordModal();
        }
    }
}

// 全局导出
window.isPasswordProtected = isPasswordProtected;
window.isPasswordRequired = isPasswordRequired;
window.isPasswordVerified = isPasswordVerified;
window.isAdminPasswordProtected = isAdminPasswordProtected;
window.isAdminPasswordVerified = isAdminPasswordVerified;
window.verifyPassword = verifyPassword;
window.verifyAdminPassword = verifyAdminPassword;
window.logoutPassword = logoutPassword;
window.ensurePasswordProtection = ensurePasswordProtection;
window.checkSession = checkSession;
window.waitForPasswordReady = waitForPasswordReady;
window.getAuthState = getAuthState;
window.getPasswordModalMode = getPasswordModalMode;
window.isAuthReadyForApp = isAuthReadyForApp;
window.handleAuthExpired = handleAuthExpired;

// SHA-256 实现（保留供配置导出等非鉴权功能使用；HTTP 环境下按需懒加载 libs/sha256.min.js）
let jsSha256LoadPromise = null;

function loadJsSha256Fallback() {
    if (typeof window._jsSha256 === 'function') {
        return Promise.resolve(window._jsSha256);
    }
    if (jsSha256LoadPromise) {
        return jsSha256LoadPromise;
    }
    jsSha256LoadPromise = new Promise((resolve, reject) => {
        if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
            jsSha256LoadPromise = null;
            reject(new Error('No SHA-256 implementation available.'));
            return;
        }
        const target = document.head || document.documentElement || document.body;
        if (!target || typeof target.appendChild !== 'function') {
            jsSha256LoadPromise = null;
            reject(new Error('No SHA-256 implementation available.'));
            return;
        }
        const prevSha256 = window.sha256;
        const script = document.createElement('script');
        script.src = '/libs/sha256.min.js';
        script.async = true;
        const cleanup = () => {
            script.onload = null;
            script.onerror = null;
        };
        script.onload = () => {
            cleanup();
            if (typeof window.sha256 === 'function' && window.sha256 !== prevSha256) {
                window._jsSha256 = window.sha256;
                window.sha256 = prevSha256 || sha256;
            }
            if (typeof window._jsSha256 === 'function') {
                resolve(window._jsSha256);
            } else {
                jsSha256LoadPromise = null;
                reject(new Error('No SHA-256 implementation available.'));
            }
        };
        script.onerror = () => {
            cleanup();
            script.remove?.();
            jsSha256LoadPromise = null;
            reject(new Error('Failed to load SHA-256 fallback script.'));
        };
        target.appendChild(script);
    });
    return jsSha256LoadPromise;
}

async function sha256(message) {
    if (window.crypto && crypto.subtle && crypto.subtle.digest) {
        const msgBuffer = new TextEncoder().encode(message);
        const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }
    if (typeof window._jsSha256 === 'function') {
        return window._jsSha256(message);
    }
    const fallback = await loadJsSha256Fallback();
    return fallback(message);
}

/**
 * 显示密码验证弹窗
 */
function showPasswordModal() {
    passwordModalMode = 'site';
    pendingAdminCallback = null;
    const passwordModal = document.getElementById('passwordModal');
    if (passwordModal) {
        // 防止出现豆瓣区域滚动条
        const doubanArea = document.getElementById('doubanArea');
        const passwordCancelBtn = document.getElementById('passwordCancelBtn');
        if (doubanArea) doubanArea.classList.add('hidden');
        if (passwordCancelBtn) passwordCancelBtn.classList.add('hidden');

        const title = passwordModal.querySelector('h2');
        const description = passwordModal.querySelector('p');
        const form = passwordModal.querySelector('form');
        const errorMsg = document.getElementById('passwordError');
        const existingRetryBtn = document.getElementById('passwordRetryBtn');
        if (existingRetryBtn) existingRetryBtn.remove?.();

        if (isPasswordRequired() && authStatusCheckFailed) {
            if (title) title.textContent = '连接验证服务失败';
            if (description) description.textContent = '暂时无法连接到验证服务，请检查网络后重试';
            if (form) form.style.display = 'none';
            if (errorMsg) {
                errorMsg.textContent = '无法获取验证状态，请重试或刷新页面';
                errorMsg.classList.remove('hidden');
                errorMsg.className = 'text-amber-400 mt-2 font-medium';
                if (typeof document.createElement === 'function' && errorMsg.parentNode?.appendChild) {
                    const retryBtn = document.createElement('button');
                    retryBtn.id = 'passwordRetryBtn';
                    retryBtn.type = 'button';
                    retryBtn.className = 'lt-btn lt-btn-primary mt-4 w-full';
                    retryBtn.textContent = '重试连接';
                    retryBtn.addEventListener('click', () => {
                        retryBtn.disabled = true;
                        retryBtn.textContent = '正在重试...';
                        initPasswordProtection();
                    });
                    errorMsg.parentNode.appendChild(retryBtn);
                }
            }
        } else if (isPasswordRequired()) {
            if (title) title.textContent = '需要设置密码';
            if (description) description.textContent = '请先在部署平台设置 PASSWORD 或 PASSWORD_HASH 环境变量来保护您的实例';
            if (form) form.style.display = 'none';
            if (errorMsg) {
                errorMsg.textContent = '为确保安全，必须设置 PASSWORD 或 PASSWORD_HASH 环境变量才能使用本服务，请联系管理员进行配置';
                errorMsg.classList.remove('hidden');
                errorMsg.className = 'text-red-500 mt-2 font-medium';
            }
        } else {
            if (title) title.textContent = '访问验证';
            if (description) description.textContent = '请输入密码继续访问';
            if (form) form.style.display = 'block';
            if (errorMsg) {
                errorMsg.textContent = '密码错误，请重试';
                errorMsg.className = 'text-red-500 mt-2 hidden';
            }
        }

        passwordModal.style.display = 'flex';

        if (!isPasswordRequired()) {
            setTimeout(() => {
                const passwordInput = document.getElementById('passwordInput');
                if (passwordInput) {
                    passwordInput.focus();
                }
            }, 100);
        }
    }
}

function showAdminPasswordModal(onSuccess) {
    passwordModalMode = 'admin';
    pendingAdminCallback = typeof onSuccess === 'function' ? onSuccess : null;
    const passwordModal = document.getElementById('passwordModal');
    if (!passwordModal) return;

    const passwordCancelBtn = document.getElementById('passwordCancelBtn');
    if (passwordCancelBtn) passwordCancelBtn.classList.remove('hidden');

    const title = passwordModal.querySelector('h2');
    const description = passwordModal.querySelector('p');
    const form = passwordModal.querySelector('form');
    const errorMsg = document.getElementById('passwordError');
    const existingRetryBtn = document.getElementById('passwordRetryBtn');
    if (existingRetryBtn) existingRetryBtn.remove?.();

    if (title) title.textContent = '设置访问验证';
    if (description) description.textContent = '请输入设置密码以打开设置面板';
    if (form) form.style.display = 'block';
    if (errorMsg) {
        errorMsg.textContent = '设置密码错误，请重试';
        errorMsg.className = 'text-red-500 mt-2 hidden';
    }

    const passwordInput = document.getElementById('passwordInput');
    if (passwordInput) passwordInput.value = '';
    passwordModal.style.display = 'flex';
    setTimeout(() => {
        if (passwordInput) passwordInput.focus();
    }, 100);
}

/**
 * 隐藏密码验证弹窗
 */
function hidePasswordModal() {
    const passwordModal = document.getElementById('passwordModal');
    if (passwordModal) {
        hidePasswordError();

        const passwordInput = document.getElementById('passwordInput');
        if (passwordInput) passwordInput.value = '';

        passwordModal.style.display = 'none';

        if (passwordModalMode === 'admin') {
            passwordModalMode = 'site';
            pendingAdminCallback = null;
            return;
        }

        if (isPasswordRequired() || (isPasswordProtected() && !isPasswordVerified())) {
            return;
        }

        // 如果启用豆瓣区域则显示豆瓣区域
        const doubanArea = document.getElementById('doubanArea');
        if (localStorage.getItem('doubanEnabled') === 'true' && doubanArea) {
            doubanArea.classList.remove('hidden');
            if (typeof initDouban === 'function') initDouban();
        }
    }
}

/**
 * 显示密码错误信息
 */
function showPasswordError() {
    const errorElement = document.getElementById('passwordError');
    if (errorElement) {
        errorElement.classList.remove('hidden');
    }
}

/**
 * 隐藏密码错误信息
 */
function hidePasswordError() {
    const errorElement = document.getElementById('passwordError');
    if (errorElement) {
        errorElement.classList.add('hidden');
    }
}

/**
 * 处理密码提交事件（异步）
 */
async function handlePasswordSubmit() {
    const passwordInput = document.getElementById('passwordInput');
    const password = passwordInput ? passwordInput.value : '';
    if (passwordModalMode === 'admin') {
        const result = await verifyAdminPassword(password);
        if (result.ok) {
            const callback = pendingAdminCallback;
            hidePasswordModal();
            callback?.();
        } else if (!result.sessionExpired) {
            showPasswordError();
            if (passwordInput) {
                passwordInput.value = '';
                passwordInput.focus();
            }
        }
        return;
    }
    if (await verifyPassword(password, { emitEvent: false })) {
        hidePasswordModal();
        emitAuthReady();
        document.dispatchEvent(new CustomEvent('passwordVerified'));
    } else {
        showPasswordError();
        if (passwordInput) {
            passwordInput.value = '';
            passwordInput.focus();
        }
    }
}

/**
 * 初始化密码验证系统：先向后端查询会话状态并同步前端状态
 */
function initPasswordProtection() {
    if (activeInitPromise) {
        return activeInitPromise;
    }

    activeInitPromise = (async () => {
        const wasVerified = isPasswordVerified();
        try {
            const status = await checkSession();

            if (status && !status.error) {
                authStatusCheckFailed = false;
                window.__ENV__ = window.__ENV__ || {};
                window.__ENV__.PASSWORD_PROTECTED = Boolean(status.configured);
                window.__ENV__.ADMIN_PASSWORD_PROTECTED = Boolean(status.adminConfigured);

                if (!status.configured) {
                    clearSessionVerified();
                    clearAdminSessionVerified();
                    showPasswordModal();
                    return;
                }
                if (status.authenticated) {
                    markSessionVerified();
                    if (status.adminAuthenticated) markAdminSessionVerified();
                    else clearAdminSessionVerified();
                    hidePasswordModal();
                    if (!wasVerified) {
                        document.dispatchEvent(new CustomEvent('passwordVerified'));
                    }
                    return;
                }
                clearSessionVerified();
                clearAdminSessionVerified();
                showPasswordModal();
                return;
            }
            authStatusCheckFailed = true;
        } catch (error) {
            authStatusCheckFailed = true;
            console.warn('检查会话状态失败，使用本地状态回退:', error);
        } finally {
            emitAuthReady();
            resolvePasswordReady();
            activeInitPromise = null;
        }

        if (isPasswordRequired() || !isPasswordVerified()) {
            showPasswordModal();
        }
    })();

    return activeInitPromise;
}

window.showPasswordModal = showPasswordModal;
window.showAdminPasswordModal = showAdminPasswordModal;
window.hidePasswordModal = hidePasswordModal;
window.handlePasswordSubmit = handlePasswordSubmit;
window.initPasswordProtection = initPasswordProtection;

document.addEventListener('DOMContentLoaded', function () {
    initPasswordProtection();
});
