document.addEventListener('DOMContentLoaded', () => {
    chrome.runtime.sendMessage({ type: "GET_STATUS" }, (resp) => {
        if (chrome.runtime.lastError || !resp) return;
        const localThreats = Number(resp.stats?.threats_blocked || 0);
        const desktopThreats = Number(resp.desktop_stats?.threats_blocked || 0);
        const localAds = Number(resp.stats?.ads_blocked || 0);
        const desktopAds = Number(resp.desktop_stats?.ads_blocked || 0);
        document.getElementById('stat-threats').textContent = Math.max(localThreats, desktopThreats).toLocaleString();
        document.getElementById('stat-ads').textContent = Math.max(localAds, desktopAds).toLocaleString();

        const corrEl = document.getElementById('stat-correlated');
        if (corrEl) {
            const corrCnt = Number(resp.correlated_count || resp.desktop_stats?.correlated_domains_count || 0);
            corrEl.textContent = corrCnt.toLocaleString();
        }
        const emailEl = document.getElementById('stat-email');
        if (emailEl) {
            const emCnt = Number(resp.desktop_stats?.email_threats_intercepted || 0);
            emailEl.textContent = emCnt.toLocaleString();
        }

        const pill = document.getElementById('status-pill');
        const s = resp.settings || {};
        if (pill) {
            if (s.malware_protection === false && s.adblock_enabled === false && s.miner_protection === false) {
                pill.textContent = 'Paused';
                pill.style.backgroundColor = '#30363d';
                pill.style.color = '#8b949e';
            } else if (s.malware_protection === false) {
                pill.textContent = 'Partial';
                pill.style.backgroundColor = '#5c4100';
                pill.style.color = '#e3b341';
            } else {
                pill.textContent = resp.companion_online ? 'Connected' : 'Local';
                pill.style.backgroundColor = resp.companion_online ? '#238636' : '#e65100';
                pill.style.color = '#ffffff';
            }
        }

        document.getElementById('chk-malware').checked = s.malware_protection !== false;
        document.getElementById('chk-adblock').checked = s.adblock_enabled !== false;
        document.getElementById('chk-miner').checked = s.miner_protection !== false;
    });

    function saveSettings() {
        const newSettings = {
            malware_protection: document.getElementById('chk-malware').checked,
            adblock_enabled: document.getElementById('chk-adblock').checked,
            miner_protection: document.getElementById('chk-miner').checked
        };
        chrome.runtime.sendMessage({ type: "UPDATE_SETTINGS", settings: newSettings }, (resp) => {
            if (!chrome.runtime.lastError && resp && resp.success === false && resp.settings) {
                document.getElementById('chk-malware').checked = resp.settings.malware_protection !== false;
                document.getElementById('chk-adblock').checked = resp.settings.adblock_enabled !== false;
                document.getElementById('chk-miner').checked = resp.settings.miner_protection !== false;
            }
        });
    }

    document.getElementById('chk-malware').addEventListener('change', saveSettings);
    document.getElementById('chk-adblock').addEventListener('change', saveSettings);
    document.getElementById('chk-miner').addEventListener('change', saveSettings);
});