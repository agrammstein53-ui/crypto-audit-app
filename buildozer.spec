[app]

# Titel der App (wird im APK und im Launcher angezeigt)
title = Ultimate Crypto Security Suite
package.name = cryptosecuritysuite
package.domain = com.kilo
source.dir = .
source.include_exts = py,png,jpg,kv,atlas,ttf
version = 1.0

# Anforderungen: Python + alle von app.py importierten Pakete
requirements = python3,streamlit,requests,fpdf,eth-account,eth-utils

# Bootstrap: WebView lädt einen lokal gestarteten Streamlit-Server
bootstrap = webview

orientation = portrait
android.permissions = INTERNET
android.api = 30
android.minapi = 23
android.ndk = 27.0.12077973

# Streamlit als Modul starten (ohne CLI), headless für Android
main = main.py

[buildozer]
log_level = 2

[app:source.include_patterns]
# nichts ausschließen
.*
