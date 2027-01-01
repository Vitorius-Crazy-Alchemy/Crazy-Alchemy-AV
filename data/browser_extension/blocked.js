document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(window.location.search);
    const url = params.get('url') || 'Unknown URL';
    const reason = params.get('reason');
    const category = params.get('category');
    document.getElementById('target-url').textContent = url;
    if (reason) {
        const prefix = category ? `[${category.toUpperCase()}] ` : '';
        document.getElementById('block-reason').textContent = prefix + reason;
    }
    const btnBack = document.getElementById('btn-back');
    if (btnBack) btnBack.addEventListener('click', () => history.back());
    const btnClose = document.getElementById('btn-close');
    if (btnClose) btnClose.addEventListener('click', () => window.close());
});