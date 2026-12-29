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

async function getProxyDiagnostic() {
    try {
        const target = '/proxy/' + encodeURIComponent('https://example.com/');
        const response = await fetch(target, {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'text/html' }
        });
        if (response.ok) {
            return { state: 'ok', detail: `代理可访问，HTTP ${response.status}` };
        }
        if (response.status === 401) {
            return { state: 'warn', detail: '代理返回 HTTP 401（请先登录验证会话）' };
        }
        return { state: 'warn', detail: `代理返回 HTTP ${response.status}` };
    } catch (error) {
        return { state: 'fail', detail: error?.message || '代理请求失败' };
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

async function renderDiagnostics() {
    if (typeof window.waitForPasswordReady === 'function') {
        await window.waitForPasswordReady();
    }

    const password = await getPasswordDiagnostic();
    setDiagnosticStatus('password-status', '密码保护', password.state, password.detail);

    const proxy = await getProxyDiagnostic();
    setDiagnosticStatus('proxy-status', '代理状态', proxy.state, proxy.detail);

    const pwa = await getPwaDiagnostic();
    setDiagnosticStatus('pwa-status', 'PWA 状态', pwa.state, pwa.detail);

    const source = getSourceDiagnostic();
    setDiagnosticStatus('source-status', '源健康', source.state, source.detail);
    window.renderSourceHealthSummary?.();
}

async function runDiagnosticsSourceHealth() {
    await window.runSourceHealthCheck?.();
    await renderDiagnostics();
}

document.addEventListener('DOMContentLoaded', renderDiagnostics);
document.addEventListener('passwordVerified', renderDiagnostics);

window.renderDiagnostics = renderDiagnostics;
window.runDiagnosticsSourceHealth = runDiagnosticsSourceHealth;
