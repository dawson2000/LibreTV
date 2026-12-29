function setDiagnosticStatus(id, label, state, detail) {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = `diagnostic-item diagnostic-${state}`;
    el.innerHTML = `
        <div class="diagnostic-title">${label}</div>
        <div class="diagnostic-detail">${escapeHtmlAttr(detail)}</div>
    `;
}

async function getPasswordDiagnostic() {
    let status = null;
    try {
        if (typeof window.checkSession === 'function') {
            status = await window.checkSession();
        } else {
            const response = await fetch('/api/auth/status', {
                method: 'GET',
                credentials: 'same-origin',
                cache: 'no-store'
            });
            if (response.ok) {
                status = await response.json();
            }
        }
    } catch {
        status = null;
    }

    const hasPassword = typeof status?.configured === 'boolean' && !status?.error
        ? status.configured
        : Boolean(window.isPasswordProtected?.());
    const verified = typeof status?.authenticated === 'boolean' && !status?.error
        ? status.authenticated
        : Boolean(window.isPasswordVerified?.());
    if (hasPassword && verified) return { state: 'ok', detail: '已配置，当前会话已验证' };
    if (hasPassword) return { state: 'warn', detail: '已配置，当前浏览器尚未验证' };
    return { state: 'fail', detail: '未检测到 PASSWORD 或 PASSWORD_HASH 配置' };
}

function resolveProxyProbeTarget() {
    let customProbe = '';
    try {
        customProbe = new URLSearchParams(window.location?.search || '').get('probeUrl') || '';
    } catch {
        customProbe = '';
    }
    const configuredProbe = String(customProbe || window.DIAGNOSTICS_PROXY_PROBE_URL || '').trim();
    if (/^https?:\/\/.+/i.test(configuredProbe)) {
        try {
            const parsed = new URL(configuredProbe);
            return { url: parsed.toString(), label: parsed.hostname };
        } catch {
            // 忽略无效自定义探测地址
        }
    }

    const selected = typeof window.SourceUtils?.getSelectedSourceIds === 'function'
        ? window.SourceUtils.getSelectedSourceIds()
        : (Array.isArray(window.DEFAULT_SELECTED_APIS) ? window.DEFAULT_SELECTED_APIS : []);
    const candidateIds = [...new Set([...selected, ...Object.keys(window.API_SITES || {})])];
    for (const id of candidateIds) {
        if (!id) continue;
        if (String(id).startsWith('custom_')) {
            const customApi = window.getCustomApiInfo?.(String(id).slice(7));
            if (customApi && /^https?:\/\/.+/i.test(customApi.url || '')) {
                return {
                    url: `${customApi.url}?ac=videolist&pg=1`,
                    label: customApi.name || '自定义源'
                };
            }
            continue;
        }
        const site = window.API_SITES?.[id];
        if (site?.api && /^https?:\/\/.+/i.test(site.api)) {
            return {
                url: `${site.api}?ac=videolist&pg=1`,
                label: site.name || id
            };
        }
    }
    return null;
}

async function getProxyDiagnostic(authReady = true) {
    if (!authReady) {
        return { state: 'warn', detail: '请先完成密码配置与会话验证后再检测代理' };
    }
    const probe = resolveProxyProbeTarget();
    if (!probe) {
        return { state: 'warn', detail: '未找到可用于探测的活动数据源，可通过 ?probeUrl= 指定或点击“检测源”' };
    }
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timeoutId = controller ? setTimeout(() => controller.abort(), 8000) : null;
    try {
        const target = '/proxy/' + encodeURIComponent(probe.url);
        const response = await fetch(target, {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'application/json, text/plain, */*' },
            ...(controller ? { signal: controller.signal } : {})
        });
        if (response.ok) {
            return { state: 'ok', detail: `代理可访问（${probe.label}），HTTP ${response.status}` };
        }
        if (response.status === 401) {
            return { state: 'warn', detail: '代理返回 HTTP 401（请先登录验证会话）' };
        }
        return { state: 'warn', detail: `代理探测 ${probe.label} 返回 HTTP ${response.status}` };
    } catch (error) {
        const message = error?.name === 'AbortError' ? '代理探测超时' : (error?.message || '代理请求失败');
        return { state: 'fail', detail: message };
    } finally {
        if (timeoutId !== null) clearTimeout(timeoutId);
    }
}

async function getPwaDiagnostic() {
    const hasServiceWorker = 'serviceWorker' in navigator;
    const controlled = Boolean(navigator.serviceWorker?.controller);
    let manifestOk = false;
    try {
        const response = await fetch('manifest.json', { cache: 'no-store' });
        manifestOk = response.ok;
    } catch {
        manifestOk = false;
    }

    if (hasServiceWorker && controlled && manifestOk) return { state: 'ok', detail: 'PWA 已由 service worker 控制' };
    if (hasServiceWorker && manifestOk) return { state: 'warn', detail: 'PWA 元数据正常，service worker 下次打开后生效' };
    return { state: 'fail', detail: '当前浏览器或 manifest 不满足 PWA 条件' };
}

function getSourceDiagnostic() {
    const report = window.loadSourceHealthReport?.();
    if (!report?.summary) {
        return { state: 'warn', detail: '尚未生成源健康报告' };
    }
    const state = report.summary.failed > 0 ? 'warn' : 'ok';
    return {
        state,
        detail: `${report.summary.successRate}% 成功，${report.summary.ok}/${report.summary.total} 个源完全可用`
    };
}

let activeDiagnosticsPromise = null;
let lastDiagnosticsAuthKey = null;

async function renderDiagnostics(options = {}) {
    const force = Boolean(options?.force);
    if (activeDiagnosticsPromise) {
        return activeDiagnosticsPromise;
    }

    activeDiagnosticsPromise = (async () => {
        if (typeof window.waitForPasswordReady === 'function') {
            await window.waitForPasswordReady();
        }

        const password = await getPasswordDiagnostic();
        const authKey = `${password.state}:${password.detail}`;
        if (!force && options?.fromEvent === 'passwordVerified' && lastDiagnosticsAuthKey === authKey) {
            return;
        }
        lastDiagnosticsAuthKey = authKey;
        setDiagnosticStatus('password-status', '密码保护', password.state, password.detail);

        const proxy = await getProxyDiagnostic(password.state === 'ok');
        setDiagnosticStatus('proxy-status', '代理状态', proxy.state, proxy.detail);

        const pwa = await getPwaDiagnostic();
        setDiagnosticStatus('pwa-status', 'PWA 状态', pwa.state, pwa.detail);

        const source = getSourceDiagnostic();
        setDiagnosticStatus('source-status', '源健康', source.state, source.detail);
        window.renderSourceHealthSummary?.();
    })().finally(() => {
        activeDiagnosticsPromise = null;
    });

    return activeDiagnosticsPromise;
}

async function runDiagnosticsSourceHealth() {
    await window.runSourceHealthCheck?.();
    await renderDiagnostics({ force: true });
}

document.addEventListener('DOMContentLoaded', () => renderDiagnostics({ fromEvent: 'DOMContentLoaded' }));
document.addEventListener('passwordVerified', () => renderDiagnostics({ fromEvent: 'passwordVerified' }));

window.renderDiagnostics = renderDiagnostics;
window.runDiagnosticsSourceHealth = runDiagnosticsSourceHealth;
