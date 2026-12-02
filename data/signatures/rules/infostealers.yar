/*
    Vitorius Antivirus - Infostealer Detection Rules
    Targets browser credential harvesting, crypto wallet stealers, and Discord/Telegram exfiltration.
    Requires corroborated multi-signal credential theft indicators to prevent false positives
    on legitimate browsers, cookie utilities, Electron apps, and webhook/bot integrations.
*/

rule Infostealer_Browser_Vault_Targeting
{
    meta:
        description = "Detects corroborated targeting and decryption of browser password vaults (Chrome, Edge, Brave, Firefox)"
        author = "Vitorius Antivirus Security Team"
        severity = "high"
        threat_type = "Infostealer"

    strings:
        // Case-sensitive credential vault & SQLite column targets (avoids matching generic prose/cookie-only tools)
        $c1 = "Login Data" ascii wide
        $c2 = "password_value" ascii wide
        $c3 = "logins.json" ascii wide
        $c4 = "key4.db" ascii wide
        $c5 = "username_value" ascii wide

        // Chromium DPAPI encrypted-key extraction pair
        $k1 = "os_crypt" ascii wide
        $k2 = "encrypted_key" ascii wide

        // Explicit browser profile directory targets
        $v1 = "\\Google\\Chrome\\User Data" ascii wide nocase
        $v2 = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $v3 = "\\BraveSoftware\\" ascii wide nocase
        $v4 = "\\Mozilla\\Firefox\\Profiles" ascii wide nocase
        $v5 = "\\Opera Software\\" ascii wide nocase

        // Windows DPAPI / Mozilla NSS credential decryption APIs
        $api1 = "CryptUnprotectData" ascii wide
        $api2 = "PK11SDR_Decrypt" ascii wide

    condition:
        (uint16(0) == 0x5A4D and filesize < 25MB and
            any of ($c*) and
            (
                (all of ($k*) and $api1 and (any of ($v*) or $c2 or $c5))
                or
                (2 of ($v*) and $api1 and ($c1 or $c2))
                or
                ($c3 and $c4 and ($api2 or any of ($v*)))
            )
        )
        or
        (filesize < 5MB and
            any of ($c*) and
            all of ($k*) and
            $api1 and
            (any of ($v*) or $c2)
        )
}

rule Infostealer_Discord_Telegram_Exfiltration
{
    meta:
        description = "Detects Discord Webhook or Telegram Bot API exfiltration combined with credential/wallet theft artifacts"
        author = "Vitorius Antivirus Security Team"
        severity = "high"
        threat_type = "Infostealer"

    strings:
        $d1 = "https://discord.com/api/webhooks/" ascii wide nocase
        $d2 = "https://discordapp.com/api/webhooks/" ascii wide nocase
        $t1 = "https://api.telegram.org/bot" ascii wide nocase

        // Explicit stealer loot summary headers & Discord encrypted-token marker
        $loot1 = "Passwords Found:" ascii wide nocase
        $loot2 = "Cookies Found:" ascii wide nocase
        $loot3 = "Wallets Found:" ascii wide nocase
        $loot4 = "Tokens Found:" ascii wide nocase
        $loot5 = "Autofills Found:" ascii wide nocase
        $loot6 = "dQw4w9WgXcQ" ascii wide

        // Credential vault / DPAPI artifacts paired with exfil endpoints
        $cred1 = "Login Data" ascii wide
        $cred2 = "Local State" ascii wide
        $cred3 = "CryptUnprotectData" ascii wide
        $cred4 = "os_crypt" ascii wide
        $cred5 = "key4.db" ascii wide
        $cred6 = "logins.json" ascii wide

    condition:
        (uint16(0) == 0x5A4D or filesize < 5MB) and
        filesize < 25MB and
        any of ($d*, $t*) and
        (
            any of ($loot*)
            or
            ($cred3 and any of ($cred1, $cred2, $cred4, $cred5, $cred6))
            or
            ($cred1 and $cred2 and $cred4)
            or
            ($cred5 and $cred6)
        )
}
