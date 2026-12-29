// 页面加载后显示弹窗脚本
document.addEventListener('DOMContentLoaded', function() {
    // 弹窗显示脚本
    // 检查用户是否已经看过声明
    const hasSeenDisclaimer = localStorage.getItem('hasSeenDisclaimer');
    
    if (!hasSeenDisclaimer) {
        // 显示弹窗
        const disclaimerModal = document.getElementById('disclaimerModal');
        const acceptBtn = document.getElementById('acceptDisclaimerBtn');
        if (disclaimerModal) {
            disclaimerModal.style.display = 'flex';
        }
        
        // 添加接受按钮事件
        acceptBtn?.addEventListener('click', function() {
            // 保存用户已看过声明的状态
            localStorage.setItem('hasSeenDisclaimer', 'true');
            // 隐藏弹窗
            if (disclaimerModal) {
                disclaimerModal.style.display = 'none';
            }
        });
    }

    // URL搜索参数处理脚本
    // 首先检查是否是播放URL格式 (/watch 开头的路径)
    if (window.location.pathname.startsWith('/watch')) {
        // 播放URL，不做额外处理，watch.html会处理重定向
        return;
    }

    const runWhenReady = (keyword, updateHistory) => {
        const searchInput = document.getElementById('searchInput');
        if (searchInput) {
            searchInput.value = keyword;
        }
        if (typeof toggleClearButton === 'function') {
            toggleClearButton();
        }

        const execute = () => {
            if (typeof search === 'function') {
                search();
            }
            updateHistory();
        };

        const runAfterAuth = async () => {
            if (typeof window.waitForPasswordReady === 'function') {
                await window.waitForPasswordReady();
            }
            if (
                window.isPasswordRequired?.()
                || (window.isPasswordProtected?.() && !window.isPasswordVerified?.())
            ) {
                document.addEventListener('passwordVerified', execute, { once: true });
                return;
            }
            execute();
        };

        setTimeout(() => {
            void runAfterAuth();
        }, 300);
    };
    
    // 检查页面路径中的搜索参数 (格式: /s=keyword)
    const path = window.location.pathname;
    const searchPrefix = '/s=';
    
    if (path.startsWith(searchPrefix)) {
        // 提取搜索关键词
        let keyword = '';
        try {
            keyword = decodeURIComponent(path.substring(searchPrefix.length));
        } catch (e) {
            console.warn('解码搜索路径关键词失败:', e);
        }
        if (keyword) {
            runWhenReady(keyword, () => {
                // 更新浏览器历史，不改变URL (保持搜索参数在地址栏)
                try {
                    window.history.replaceState(
                        { search: keyword }, 
                        `搜索: ${keyword} - LibreTV`, 
                        window.location.href
                    );
                } catch (e) {
                    console.error('更新浏览器历史失败:', e);
                }
            });
            return;
        }
    }
    
    // 也检查查询字符串中的搜索参数 (格式: ?s=keyword)
    const urlParams = new URLSearchParams(window.location.search);
    const searchQuery = urlParams.get('s');
    
    if (searchQuery) {
        runWhenReady(searchQuery, () => {
            // 更新URL为规范格式
            try {
                window.history.replaceState(
                    { search: searchQuery }, 
                    `搜索: ${searchQuery} - LibreTV`, 
                    `/s=${encodeURIComponent(searchQuery)}`
                );
            } catch (e) {
                console.error('更新浏览器历史失败:', e);
            }
        });
    }
});
