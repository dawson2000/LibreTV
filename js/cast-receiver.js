(function () {
    let castHls = null;

    function getCastParam(name) {
        return new URLSearchParams(window.location.search).get(name) || '';
    }

    function setCastStatus(message) {
        const status = document.getElementById('castStatus');
        if (status) status.textContent = message;
    }

    function clampCastPosition(position, duration) {
        const numericPosition = Number(position || 0);
        if (!Number.isFinite(numericPosition) || numericPosition <= 0) return 0;

        const numericDuration = Number(duration || 0);
        if (!Number.isFinite(numericDuration) || numericDuration <= 0) return numericPosition;

        return Math.min(numericPosition, Math.max(0, numericDuration - 2));
    }

    function destroyCastHls() {
        if (castHls && castHls.destroy) {
            try {
                castHls.destroy();
            } catch (e) {
            }
        }
        castHls = null;
    }

    function parseProxyPath(url) {
        const shared = window.PlayerUrlUtils?.parseProxyUrl || window.PlayerEnhancements?.parseProxyUrl;
        if (typeof shared === 'function') return shared(url);
        const raw = String(url || '').trim();
        if (!raw) return null;
        try {
            const parsed = new URL(raw, window.location.origin);
            if (!parsed.pathname.startsWith('/proxy/')) return null;
            if (parsed.origin !== window.location.origin) return null;
            const encoded = parsed.pathname.slice('/proxy/'.length);
            if (!encoded) return null;
            return { proxyUrl: parsed.href, targetUrl: decodeURIComponent(encoded), search: parsed.search, hash: parsed.hash };
        } catch {
            return null;
        }
    }

    function isM3u8Url(url) {
        const shared = window.PlayerUrlUtils?.isM3u8Url || window.PlayerEnhancements?.isM3u8Url;
        if (typeof shared === 'function') return shared(url);
        const raw = String(url || '').trim();
        if (!raw) return false;
        const proxied = parseProxyPath(raw);
        const candidate = proxied ? proxied.targetUrl : raw;
        try {
            return /\.m3u8$/i.test(new URL(candidate, window.location.origin).pathname);
        } catch {
            return /\.m3u8(?:[?#]|$)/i.test(candidate);
        }
    }

    function validateCastStreamUrl(raw) {
        const text = String(raw || '').trim();
        if (!text) return '';
        try {
            if (text.startsWith('/') && !text.startsWith('//')) {
                const parsed = new URL(text, window.location.origin);
                return parsed.origin === window.location.origin && parsed.pathname.startsWith('/proxy/') ? parsed.href : '';
            }
            if (!/^https?:\/\//i.test(text)) return '';
            const parsed = new URL(text);
            if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
            return parsed.href;
        } catch {
            return '';
        }
    }

    function restoreCastPosition(video, requestedPosition) {
        const position = clampCastPosition(requestedPosition, video.duration);
        if (position <= 0) return;

        try {
            video.currentTime = position;
        } catch (e) {
        }
    }

    function tryStartCastPlayback(video) {
        const promise = video.play();
        if (!promise || typeof promise.catch !== 'function') return;

        promise
            .then(() => setCastStatus('正在投屏播放'))
            .catch(() => {
                video.muted = true;
                video.play()
                    .then(() => setCastStatus('已静音投屏播放，可在电视端或浏览器恢复声音'))
                    .catch(() => setCastStatus('投屏页面已打开，请在播放设备上点击播放'));
            });
    }

    function attachCastSource(video, url, requestedPosition) {
        destroyCastHls();

        if (isM3u8Url(url) && typeof Hls !== 'undefined' && Hls.isSupported()) {
            castHls = new Hls({
                enableWorker: true,
                lowLatencyMode: false,
                backBufferLength: 60,
                maxBufferLength: 60,
                maxMaxBufferLength: 120
            });
            castHls.loadSource(url);
            castHls.attachMedia(video);
            castHls.on(Hls.Events.MANIFEST_PARSED, () => {
                restoreCastPosition(video, requestedPosition);
                tryStartCastPlayback(video);
            });
            castHls.on(Hls.Events.ERROR, (event, data) => {
                if (data?.response?.code === 401) {
                    setCastStatus('投屏访问需要登录验证，请先在主页面重新登录后重试');
                    return;
                }
                if (data?.fatal) {
                    setCastStatus('投屏播放失败，请返回原页面更换资源');
                }
            });
            return;
        }

        video.src = url;
        video.addEventListener('error', () => {
            if (parseProxyPath(url)) {
                fetch(url, { method: 'HEAD', credentials: 'same-origin' })
                    .then(response => {
                        if (response.status === 401) {
                            setCastStatus('投屏访问需要登录验证，请先在主页面重新登录后重试');
                        } else {
                            setCastStatus('投屏播放失败，请返回原页面更换资源');
                        }
                    })
                    .catch(() => setCastStatus('投屏播放失败，请返回原页面更换资源'));
            } else {
                setCastStatus('投屏播放失败，请返回原页面更换资源');
            }
        }, { once: true });
        video.addEventListener('loadedmetadata', () => {
            restoreCastPosition(video, requestedPosition);
            tryStartCastPlayback(video);
        }, { once: true });
        video.load();
    }

    function initCastReceiver() {
        const video = document.getElementById('castVideo');
        const titleEl = document.getElementById('castTitle');
        const rawUrl = getCastParam('url');
        const url = validateCastStreamUrl(rawUrl);
        const title = getCastParam('title') || 'LibreTV 投屏';
        const requestedPosition = Number(getCastParam('position') || 0);

        document.title = `${title} - LibreTV 投屏`;
        if (titleEl) titleEl.textContent = title;

        if (!video || !url) {
            setCastStatus(rawUrl ? '不支持的投屏播放地址，请返回原页面重试' : '缺少投屏播放地址，请返回原页面重试');
            return;
        }

        video.disableRemotePlayback = false;
        video.setAttribute('x-webkit-airplay', 'allow');
        video.setAttribute('playsinline', 'true');

        setCastStatus('正在加载投屏视频...');
        attachCastSource(video, url, requestedPosition);
    }

    window.addEventListener('pagehide', destroyCastHls);
    window.addEventListener('beforeunload', destroyCastHls);
    window.initCastReceiver = initCastReceiver;
    document.addEventListener('DOMContentLoaded', initCastReceiver);
})();
