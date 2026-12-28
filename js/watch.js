// 兼容旧版 /watch 书签：立即将参数转发到 player.html，不做人为等待
(function() {
    const currentParams = new URLSearchParams(window.location.search);
    const playerUrlObj = new URL('player.html', window.location.origin);

    // 保留所有原始参数
    currentParams.forEach((value, key) => {
        playerUrlObj.searchParams.set(key, value);
    });

    const referrer = document.referrer;
    const backUrl = currentParams.get('back');

    // 确定返回URL优先级：1. 指定的back参数 2. referrer 3. 首页
    let returnUrl = '';
    if (backUrl) {
        try {
            returnUrl = decodeURIComponent(backUrl);
        } catch {
            returnUrl = backUrl;
        }
    } else if (referrer && referrer.trim() !== '') {
        returnUrl = referrer;
    } else {
        returnUrl = '/';
    }

    // 仅允许同源 http/https 返回地址
    try {
        const parsedReturn = new URL(returnUrl, window.location.origin);
        if (parsedReturn.origin !== window.location.origin || !['http:', 'https:'].includes(parsedReturn.protocol)) {
            returnUrl = '/';
        } else {
            returnUrl = parsedReturn.toString();
        }
    } catch {
        returnUrl = '/';
    }

    if (!playerUrlObj.searchParams.has('returnUrl')) {
        playerUrlObj.searchParams.set('returnUrl', returnUrl);
    }

    try {
        localStorage.setItem('lastPageUrl', returnUrl);
        if (returnUrl.includes('/s=') || returnUrl.includes('?s=')) {
            localStorage.setItem('cameFromSearch', 'true');
            localStorage.setItem('searchPageUrl', returnUrl);
        }
    } catch {
        // 忽略存储不可用错误
    }

    const finalPlayerUrl = playerUrlObj.toString();

    const manualRedirect = document.getElementById('manual-redirect');
    if (manualRedirect) {
        manualRedirect.href = finalPlayerUrl;
    }

    const metaRefresh = document.querySelector('meta[http-equiv="refresh"]');
    if (metaRefresh) {
        metaRefresh.content = `0; url=${finalPlayerUrl}`;
    }

    window.location.replace(finalPlayerUrl);
})();