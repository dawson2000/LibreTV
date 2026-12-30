// Keep keyboard focus inside active dialogs (static and dynamic) and return it on close.
document.addEventListener('DOMContentLoaded', () => {
    const FOCUSABLE_SELECTOR = 'button:not([disabled]),a[href],input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
    const closeByButtonOrRemove = (modal, selector) => {
        const closeBtn = modal.querySelector(selector);
        if (closeBtn) closeBtn.click();
        else modal.remove();
    };
    const isAuthBlocked = () => Boolean(
        window.isPasswordRequired?.()
        || (window.isPasswordProtected?.() && !window.isPasswordVerified?.())
    );

    const MODAL_CONFIGS = {
        modal: {
            labelId: 'modalTitle',
            onEscape: () => window.closeModal?.()
        },
        passwordModal: {
            label: '访问验证',
            onEscape: () => {
                if (!isAuthBlocked()) window.hidePasswordModal?.();
            }
        },
        disclaimerModal: {
            label: '使用声明',
            onEscape: modal => {
                modal.style.display = 'none';
                window.notifyDisclaimerClosed?.();
            }
        },
        firstRunGuideModal: {
            label: '首次使用',
            onEscape: modal => {
                if (typeof window.dismissFirstRunGuide === 'function') {
                    window.dismissFirstRunGuide();
                } else {
                    modal.remove();
                }
            }
        },
        tagManageModal: {
            label: '标签管理',
            onEscape: modal => closeByButtonOrRemove(modal, '#closeTagModal')
        },
        messageBoxModal: {
            label: '提示',
            onEscape: modal => closeByButtonOrRemove(modal, '#closeBoxModal')
        },
        showImportBoxModal: {
            label: '导入配置',
            onEscape: modal => closeByButtonOrRemove(modal, '#closeBoxModal')
        },
        importUrlModal: {
            label: '从URL导入配置',
            onEscape: modal => closeByButtonOrRemove(modal, '#closeUrlModal')
        }
    };

    const boundModals = new WeakSet();
    const modalState = new WeakMap();

    const isModalOpen = modal => {
        if (!modal?.isConnected) return false;
        const inlineDisplay = modal.style?.display;
        if (inlineDisplay === 'none') return false;
        if (inlineDisplay) return true;
        return !modal.classList.contains('hidden') && !modal.hidden;
    };

    const applyLabel = (modal, config) => {
        if (config.labelId && document.getElementById(config.labelId)) {
            modal.setAttribute('aria-labelledby', config.labelId);
            return;
        }
        const heading = modal.querySelector('h2,h3,h4');
        if (heading) {
            if (!heading.id) heading.id = `${modal.id}Title`;
            modal.setAttribute('aria-labelledby', heading.id);
        } else if (config.label) {
            modal.removeAttribute('aria-labelledby');
            modal.setAttribute('aria-label', config.label);
        }
    };

    const getFocusable = modal => [...modal.querySelectorAll(FOCUSABLE_SELECTOR)]
        .filter(element => element.getClientRects?.().length);

    const syncModalState = modal => {
        const state = modalState.get(modal);
        if (!state) return;
        const isOpen = isModalOpen(modal);
        if (isOpen && !state.wasOpen) {
            state.previousFocus = document.activeElement;
            if (!modal.contains(document.activeElement)) {
                (getFocusable(modal)[0] || modal).focus();
            }
        } else if (!isOpen && state.wasOpen && state.previousFocus?.isConnected) {
            state.previousFocus.focus();
            state.previousFocus = null;
        }
        state.wasOpen = isOpen;
    };

    const bindModal = (modal, config) => {
        if (!modal || boundModals.has(modal)) return;
        boundModals.add(modal);
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.tabIndex = -1;
        applyLabel(modal, config);

        const state = { previousFocus: null, wasOpen: false };
        modalState.set(modal, state);

        const attrObserver = new MutationObserver(() => {
            applyLabel(modal, config);
            syncModalState(modal);
        });
        attrObserver.observe(modal, {
            attributes: true,
            attributeFilter: ['class', 'style', 'hidden'],
            childList: true
        });
        state.observer = attrObserver;

        modal.addEventListener('keydown', event => {
            if (event.key === 'Escape') {
                event.preventDefault();
                config.onEscape(modal, event);
                return;
            }
            if (event.key !== 'Tab') return;
            const focusable = getFocusable(modal);
            if (!focusable.length) {
                event.preventDefault();
                modal.focus();
                return;
            }
            const first = focusable[0];
            const last = focusable.at(-1);
            const active = document.activeElement;
            if (!modal.contains(active)) {
                event.preventDefault();
                (event.shiftKey ? last : first).focus();
            } else if (event.shiftKey && (active === first || active === modal)) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && active === last) {
                event.preventDefault();
                first.focus();
            }
        });

        // Dynamic dialogs are appended already visible.
        syncModalState(modal);
    };

    const scanNode = node => {
        if (!node || node.nodeType !== 1) return;
        if (node.id && MODAL_CONFIGS[node.id]) {
            bindModal(node, MODAL_CONFIGS[node.id]);
        }
        for (const [id, config] of Object.entries(MODAL_CONFIGS)) {
            const match = node.id === id ? node : node.querySelector?.(`#${id}`);
            if (match) bindModal(match, config);
        }
    };

    for (const [id, config] of Object.entries(MODAL_CONFIGS)) {
        const existing = document.getElementById(id);
        if (existing) bindModal(existing, config);
    }

    if (document.body) {
        const bodyObserver = new MutationObserver(mutations => {
            for (const mutation of mutations) {
                for (const node of mutation.addedNodes) {
                    scanNode(node);
                }
                for (const node of mutation.removedNodes) {
                    if (node?.nodeType !== 1) continue;
                    const candidates = [node, ...(node.querySelectorAll?.('[role="dialog"]') || [])];
                    for (const candidate of candidates) {
                        const state = modalState.get(candidate);
                        if (!state) continue;
                        state.observer?.disconnect();
                        if (state.wasOpen && state.previousFocus?.isConnected) {
                            state.previousFocus.focus();
                            state.previousFocus = null;
                        }
                        state.wasOpen = false;
                    }
                }
            }
        });
        bodyObserver.observe(document.body, { childList: true });
    }
});
