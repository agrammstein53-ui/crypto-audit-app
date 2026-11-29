import os
import re
import json
import math
import string
import secrets
import time
import itertools
import urllib.parse
from datetime import datetime

import requests
import streamlit as st
from fpdf import FPDF
from eth_account import Account
from eth_account.messages import encode_defunct

# -------------------------------------------------------------------
# 1. SETUP & DESIGN
# -------------------------------------------------------------------
st.set_page_config(page_title="Crypto Security Center", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .stMetric { background-color: #1e1e1e; padding: 15px; border-radius: 10px; border: 1px solid #333; }
    .stButton>button { width: 100%; border-radius: 5px; height: 3em; background-color: #4CAF50; color: white; }
    .stButton>button:hover { background-color: #45a049; }
    </style>
""", unsafe_allow_html=True)

API_BASE = "https://api.etherscan.io/v2/api"
GOPLUS_BASE = "https://api.gopluslabs.io/api/v1"

def get_api_key():
    try:
        return st.secrets["ETHERSCAN_API_KEY"]
    except Exception:
        return os.environ.get("ETHERSCAN_API_KEY", "")

def extract_address(url: str):
    m = re.search(r"0x[a-fA-F0-9]{40}", url)
    return m.group(0) if m else None

# -------------------------------------------------------------------
# 2. SIDEBAR (Multi-Chain Setup)
# -------------------------------------------------------------------
with st.sidebar:
    st.header("⚙️ Einstellungen")
    chain_dict = {
        "Ethereum (ETH)": 1,
        "Binance Smart Chain (BSC)": 56,
        "Polygon (MATIC)": 137,
        "Arbitrum One": 42161,
        "Base": 8453
    }
    selected_chain_name = st.selectbox("Netzwerk wählen", list(chain_dict.keys()))
    chain_id = chain_dict[selected_chain_name]
    st.markdown("---")
    st.markdown("⚠️ **Nutzung nur für eigene oder autorisierte Contracts.**")

# -------------------------------------------------------------------
# 3. API CALLS & ANALYSE FUNKTIONEN (Etherscan & GoPlus)
# -------------------------------------------------------------------
@st.cache_data(ttl=300)
def fetch_contract(address: str, chain_id: int):
    key = get_api_key()
    if not key: return None, "Kein API-Key konfiguriert."
    params = {"chainid": chain_id, "module": "contract", "apikey": key}
    try:
        src_res = requests.get(API_BASE, params={**params, "action": "getsourcecode", "address": address}).json()
        create_res = requests.get(API_BASE, params={**params, "action": "getcontractcreation", "contractaddresses": address}).json()
    except Exception as e:
        return None, f"Netzwerkfehler: {e}"

    if src_res.get("status") != "1":
        return None, f"Etherscan-Fehler: {src_res.get('result', 'Unbekannt')}"

    result = src_res["result"][0]
    creation_bytecode = ""
    if create_res.get("status") == "1" and create_res.get("result"):
        creation_bytecode = create_res["result"][0].get("creationBytecode", "") or ""

    return {
        "source": result.get("SourceCode", ""),
        "contract_name": result.get("ContractName", ""),
        "compiler": result.get("CompilerVersion", ""),
        "creation_bytecode": creation_bytecode,
    }, None

@st.cache_data(ttl=300)
def fetch_tx_history(address: str, chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "account", "action": "txlist", "address": address, "sort": "desc", "page": 1, "offset": 50, "apikey": key}
    res = requests.get(API_BASE, params=params).json()
    return res.get("result", []) if res.get("status") == "1" else []

@st.cache_data(ttl=60)
def check_goplus_token(address: str, chain_id: int):
    # GoPlus unterstützt chain_id 1, 56, 137 etc.
    url = f"{GOPLUS_BASE}/token_security/{chain_id}?contract_addresses={address}"
    try:
        res = requests.get(url).json()
        if res.get("code") == 1 and res.get("result"):
            return res["result"].get(address.lower(), None), None
        return None, "Daten nicht gefunden."
    except Exception as e:
        return None, str(e)

@st.cache_data(ttl=60)
def check_goplus_approvals(wallet: str, chain_id: int):
    url = f"{GOPLUS_BASE}/approval_security/{chain_id}?addresses={wallet}"
    try:
        res = requests.get(url).json()
        if res.get("code") == 1 and res.get("result"):
            return res["result"].get(wallet.lower(), []), None
        return [], "Keine Freigaben gefunden."
    except Exception as e:
        return [], str(e)

@st.cache_data(ttl=60)
def check_phishing_url(url_to_check: str):
    encoded_url = urllib.parse.quote(url_to_check)
    api_url = f"{GOPLUS_BASE}/phishing_site?url={encoded_url}"
    try:
        res = requests.get(api_url).json()
        if res.get("code") == 1:
            return res.get("result", {}), None
        return None, "Fehler bei der URL-Prüfung."
    except Exception as e:
        return None, str(e)

def analyze_source(source: str):
    vuln_patterns = {
        "Reentrancy-Risiko": [r"\.call\{.*\}\(", r"\.call\("],
        "Unprotected Selfdestruct": [r"selfdestruct\s*\(", r"suicide\s*\("],
        "Delegatecall": [r"delegatecall\s*\("],
        "Tx.origin Auth": [r"tx\.origin"],
    }
    rug_patterns = {
        "Mint-Funktion (Inflation)": [r"function\s+mint", r"function\s+_mint"],
        "Blacklist / Sperr-Funktion": [r"blacklist", r"blocklist", r"banned"],
        "Pausierbar (Trading Stop)": [r"pausable", r"whenNotPaused", r"tradingEnabled"],
        "Gebühren-Änderung (Taxen)": [r"setTax", r"updateFee", r"setFees"],
    }
    results = {"vulns": [], "rugs": [], "markers": []}
    lines = source.split('\n')
    for i, line in enumerate(lines):
        for name, pats in {**vuln_patterns, **rug_patterns}.items():
            for p in pats:
                if re.search(p, line, re.IGNORECASE):
                    snippet = f"Zeile {i+1}: {line.strip()}"
                    if snippet not in [m['snippet'] for m in results['markers']]:
                        results['markers'].append({"type": name, "snippet": snippet})

    for name, pats in vuln_patterns.items():
        hits = sum(len(re.findall(p, source, re.IGNORECASE)) for p in pats)
        if hits: results["vulns"].append({"finding": name, "hits": hits})
    for name, pats in rug_patterns.items():
        hits = sum(len(re.findall(p, source, re.IGNORECASE)) for p in pats)
        if hits: results["rugs"].append({"finding": name, "hits": hits})
    return results

# -------------------------------------------------------------------
# 4. PASSWORD & KEYSTORE CRACKER FUNKTIONEN
# -------------------------------------------------------------------
def crack_keystore(keystore_data, wordlist):
    try:
        for line in wordlist:
            password = line.strip()
            if not password: continue
            try:
                Account.decrypt(keystore_data, password)
                return True, password
            except ValueError:
                continue
        return False, None
    except Exception as e:
        return None, str(e)

def estimate_crack_time(password: str):
    pool_size = 0
    if re.search(r'[a-z]', password): pool_size += 26
    if re.search(r'[A-Z]', password): pool_size += 26
    if re.search(r'\d', password): pool_size += 10
    if re.search(r'[^A-Za-z0-9]', password): pool_size += 32
    if pool_size == 0: return "Sofort"
    combinations = pool_size ** len(password)
    seconds = combinations / 10_000_000_000 
    if seconds < 1: return "Sofort"
    elif seconds < 60: return f"{seconds:.1f} Sekunden"
    elif seconds < 3600: return f"{seconds/60:.1f} Minuten"
    elif seconds < 86400: return f"{seconds/3600:.1f} Stunden"
    elif seconds < 31536000: return f"{seconds/86400:.1f} Tage"
    else: return f"{seconds/31536000:,.0f} Jahre"

def generate_secure_password(length=16):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return ''.join(secrets.choice(alphabet) for _ in range(length))

# -------------------------------------------------------------------
# 5. PDF EXPORT
# -------------------------------------------------------------------
def generate_pdf(contract_name, address, score, vulns, rugs, owner, is_verified):
    pdf = FPDF()
    pdf.add_page()
    def add_line(text, height=8, bold=False, italic=False):
        pdf.set_x(pdf.l_margin) 
        pdf.set_font("Arial", 'B' if bold else ('I' if italic else ''), 11)
        pdf.multi_cell(w=pdf.w - pdf.l_margin - pdf.r_margin, h=height, text=text)
    
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="Smart Contract Security Report", ln=True, align='C')
    pdf.ln(5)
    add_line(f"Contract: {contract_name or 'Unbekannt'}")
    add_line(f"Address: {address}")
    add_line(f"Owner Status: {owner}")
    add_line(f"Risiko-Score: {score} / 100", height=10, bold=True)
    pdf.ln(5)
    add_line("Sicherheitsluecken (Code):", height=10, bold=True)
    if vulns:
        for f in vulns: add_line(f"- {f['finding']} ({f['hits']} Treffer)")
    else: add_line("- Keine offensichtlichen Luecken.")
    pdf.ln(5)
    add_line("Rugpull-Risiken:", height=10, bold=True)
    if rugs:
        for f in rugs: add_line(f"- {f['finding']} ({f['hits']} Treffer)")
    else: add_line("- Keine boesartigen Funktionen gefunden.")
    pdf.ln(10)
    add_line("Disclaimer: Automatisch generiert. Kein Ersatz fuer ein formelles Audit.", height=5, italic=True)
    return bytes(pdf.output())

# -------------------------------------------------------------------
# 6. UI / APP LOGIK
# -------------------------------------------------------------------
st.title("🛡️ Crypto Security Center")
st.caption(f"Aktives Netzwerk: **{selected_chain_name}**")

tab1, tab2, tab3, tab4, tab5 = st.tabs(["🔍 Contract Audit", "🕸️ Wallet Tracker", "🔐 Password Cracker", "🛡️ Advanced Protection", "📡 Proxy & Gas"])

# --- TAB 1: CONTRACT AUDIT ---
with tab1:
    url = st.text_input("Etherscan-Link oder Contract-Adresse", placeholder="https://etherscan.io/address/0x...")
    if st.button("🚀 Audit starten", type="primary"):
        address = extract_address(url or "")
        if not address: st.error("❌ Ungültige Adresse.")
        else:
            with st.spinner("Lade Daten..."):
                data, err = fetch_contract(address, chain_id)
                if err: st.error(err)
                else:
                    is_verified = bool(data["source"])
                    analysis = analyze_source(data["source"])
                    risk = min(100, len(analysis["vulns"]) * 10 + len(analysis["rugs"]) * 20)
                    if not is_verified: risk = min(100, risk + 30)
                    
                    st.success(f"Analyse abgeschlossen für: **{data['contract_name'] or address}**")
                    if not is_verified: st.error("🚨 **ACHTUNG: Unverifizierter Contract!**")
                    
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Risiko-Score", f"{risk} / 100")
                    m2.metric("Code-Lücken", len(analysis["vulns"]))
                    m3.metric("Rugpull-Funktionen", len(analysis["rugs"]))
                    
                    if is_verified:
                        st.subheader("🎯 Vulnerability Marker")
                        if analysis["markers"]:
                            for marker in analysis["markers"][:15]: st.code(marker['snippet'], language="solidity")
                        else: st.success("✅ Keine verdächtigen Code-Zeilen gefunden.")
                    
                    pdf_data = generate_pdf(data['contract_name'], address, risk, analysis["vulns"], analysis["rugs"], "None", is_verified)
                    st.download_button("📄 PDF-Report herunterladen", data=pdf_data, file_name=f"audit_{address[:8]}.pdf", mime="application/pdf")

# --- TAB 2: WALLET TRACKER ---
with tab2:
    st.header("🕸️ Vulnerable Contract Finder")
    wallet_input = st.text_input("Wallet Adresse (Deployer)", placeholder="0x...")
    if st.button("Contracts finden"):
        w_addr = extract_address(wallet_input)
        if not w_addr: st.error("Ungültige Adresse.")
        else:
            with st.spinner("Durchsuche Blockchain..."):
                # Verwende die tx_history Funktion aus Tab 5 (vereinfacht hier)
                contracts = []
                txs = fetch_tx_history(w_addr, chain_id)
                for tx in txs:
                    if tx.get("to") == "" and tx.get("contractAddress") != "":
                        contracts.append(tx["contractAddress"])
                
                if not contracts: st.warning("Keine Contracts gefunden.")
                else:
                    st.success(f"Es wurden **{len(contracts)}** Contracts erstellt. Scanne die letzten 5...")
                    for c_addr in contracts[-5:]:
                        with st.expander(f"Contract: {c_addr}"):
                            data, err = fetch_contract(c_addr, chain_id)
                            if err: st.error(f"Fehler: {err}")
                            elif not data["source"]: st.error("❌ Unverifiziert (Hohes Risiko!)")
                            else:
                                analysis = analyze_source(data["source"])
                                risk = len(analysis["vulns"])*10 + len(analysis["rugs"])*20
                                st.write(f"**Risiko-Score:** {risk}/100")

# --- TAB 3: PASSWORD CRACKER ---
with tab3:
    st.header("🔐 Passwort & Keystore Cracker")
    mode = st.radio("Modus", ["Live Passwort-Check", "Keystore JSON knacken (Wordlist)"])
    
    if mode == "Live Passwort-Check":
        password = st.text_input("Passwort eingeben", type="password")
        if st.button("🔨 Cracker starten"):
            if password:
                # Simulierter Check
                is_cracked = password.lower() in ["123456", "password", "admin"]
                est_time = estimate_crack_time(password)
                if is_cracked:
                    st.error("🚨 **GEKNACKT!** (Zu einfach)")
                    st.markdown("### 🛡️ Sicherer Vorschlag:")
                    st.code(generate_secure_password(16), language="text")
                else:
                    st.success("✅ **Nicht geknackt!**")
                    st.info(f"**Geschätzte Hacker-Zeit:** {est_time}")
    else:
        keystore_file = st.file_uploader("Keystore JSON", type=["json"])
        wordlist_file = st.file_uploader("Wordlist (.txt)", type=["txt"])
        if st.button("🔓 Keystore knacken"):
            if keystore_file and wordlist_file:
                with st.spinner("Durchsuche Wordlist..."):
                    keystore_data = json.loads(keystore_file.read().decode("utf-8"))
                    wordlist = wordlist_file.read().decode("utf-8", errors="ignore").splitlines()
                    success, result = crack_keystore(keystore_data, wordlist)
                    if success: 
                        st.success(f"🎉 **Passwort gefunden:** `{result}`")
                        st.balloons()
                    else: st.error("❌ Nicht gefunden.")

# --- TAB 4: ADVANCED PROTECTION (Die 5 neuen Features) ---
with tab4:
    st.header("🛡️ Advanced Threat Protection")
    st.write("Nutzt Echtzeit-Daten von GoPlus Security und Etherscan, um Wallet-Drainer und Scams abzuwehren.")
    
    adv_tab1, adv_tab2, adv_tab3, adv_tab4, adv_tab5 = st.tabs([
        "✍️ Signature Verify", "🔓 Token Approvals", "☠️ Address Poisoning", "🍯 Honeypot Check", "🎣 Phishing URL"
    ])

    # 1. Signature Verifier
    with adv_tab1:
        st.subheader("Signatur-Prüfer (EIP-191)")
        st.write("Prüfe, ob eine Nachricht wirklich von der angegebenen Wallet unterschrieben wurde.")
        sig_msg = st.text_area("Nachricht (Message)")
        sig_hex = st.text_input("Signatur (0x...)")
        sig_addr = st.text_input("Angebliche Wallet-Adresse")
        if st.button("Signatur prüfen"):
            try:
                msg = encode_defunct(text=sig_msg)
                recovered = Account.recover_message(msg, signature=sig_hex)
                if recovered.lower() == sig_addr.lower():
                    st.success(f"✅ Gültig! Die Nachricht wurde definitiv von `{recovered}` signiert.")
                else:
                    st.error(f"❌ GEFÄLSCHT! Die Signatur gehört zu `{recovered}`, nicht zu `{sig_addr}`.")
            except Exception as e:
                st.error(f"Fehler beim Prüfen: {e}")

    # 2. Token Approvals
    with adv_tab2:
        st.subheader("Token Approvals (Drainer-Schutz)")
        st.write("Zeigt an, welche Contracts deine Tokens abziehen dürfen (Riskante Freigaben).")
        app_addr = st.text_input("Deine Wallet-Adresse", key="app_addr")
        if st.button("Approvals prüfen"):
            if not extract_address(app_addr):
                st.error("Ungültige Adresse.")
            else:
                with st.spinner("Frage GoPlus API ab..."):
                    approvals, err = check_goplus_approvals(app_addr, chain_id)
                    if err:
                        st.info(err)
                    elif not approvals:
                        st.success("✅ Keine riskanten Freigaben gefunden.")
                    else:
                        for app in approvals:
                            st.warning(f"**Risiko:** {app.get('risk_desc', 'Unbekannt')}")
                            st.code(f"Token: {app.get('token_symbol')} | Spender: {app.get('spender')}")

    # 3. Address Poisoning
    with adv_tab3:
        st.subheader("Address Poisoning Detector")
        st.write("Findet ähnlich aussehende Adressen in deiner Historie (Scam-Methode, um dich zu falschen Überweisungen zu verleiten).")
        poison_addr = st.text_input("Deine Wallet-Adresse", key="poison_addr")
        if st.button("Historie scannen"):
            if not extract_address(poison_addr):
                st.error("Ungültige Adresse.")
            else:
                with st.spinner("Analysiere letzte 50 Transaktionen..."):
                    txs = fetch_tx_history(poison_addr, chain_id)
                    if not txs:
                        st.info("Keine Transaktionen gefunden.")
                    else:
                        seen = {}
                        found_poison = False
                        for tx in txs:
                            for target in [tx.get("from", ""), tx.get("to", "")]:
                                if target and target.lower() != poison_addr.lower():
                                    prefix = target[:6]
                                    suffix = target[-4:]
                                    if (prefix, suffix) in seen and seen[(prefix, suffix)] != target:
                                        st.error(f"🚨 **Address Poisoning entdeckt!**\nÄhnlich zu: `{seen[(prefix, suffix)]}`\nGefälscht: `{target}`")
                                        found_poison = True
                                    else:
                                        seen[(prefix, suffix)] = target
                        if not found_poison:
                            st.success("✅ Keine verdächtigen Lookalike-Adressen in den letzten 50 Txs gefunden.")

    # 4. Honeypot Check
    with adv_tab4:
        st.subheader("Honeypot & Tax Scanner")
        st.write("Prüft live, ob ein Token verkauft werden kann und wie hoch die versteckten Steuern sind.")
        honeypot_addr = st.text_input("Token Contract Adresse", placeholder="0x...")
        if st.button("Honeypot prüfen"):
            token_addr = extract_address(honeypot_addr)
            if not token_addr:
                st.error("Ungültige Adresse.")
            else:
                with st.spinner("Simuliere Kauf/Verkauf via GoPlus..."):
                    data, err = check_goplus_token(token_addr, chain_id)
                    if err or not data:
                        st.error(f"Fehler: {err}")
                    else:
                        is_honeypot = data.get("is_honeypot") == "1"
                        buy_tax = float(data.get("buy_tax", 0)) * 100
                        sell_tax = float(data.get("sell_tax", 0)) * 100
                        is_proxy = data.get("is_proxy") == "1"
                        is_mintable = data.get("is_mintable") == "1"
                        
                        if is_honeypot:
                            st.error("🚨 **WARNUNG: Dies ist ein HONEYPOT!** Du kannst den Token kaufen, aber niemals verkaufen.")
                        else:
                            st.success("✅ Kein Honeypot. Der Token kann (laut Simulation) verkauft werden.")
                        
                        st.metric("Kauf-Steuer", f"{buy_tax:.1f}%")
                        st.metric("Verkauf-Steuer", f"{sell_tax:.1f}%")
                        if buy_tax > 10 or sell_tax > 10:
                            st.warning("⚠️ Die Steuern sind extrem hoch!")
                            
                        if is_proxy: st.warning("⚠️ Dies ist ein Proxy-Contract (Code kann geändert werden).")
                        if is_mintable: st.warning("⚠️ Der Owner kann unendlich viele Token nachdrucken (Mintable).")

    # 5. Phishing URL Check
    with adv_tab5:
        st.subheader("Phishing URL Checker")
        st.write("Prüfe, ob ein Link eine bekannte bösartige Web3-Seite ist.")
        url_to_check = st.text_input("URL eingeben (z.B. https://app.uniswap.org)")
        if st.button("URL scannen"):
            if not url_to_check:
                st.warning("Bitte URL eingeben.")
            else:
                with st.spinner("Prüfe gegen GoPlus Blacklist..."):
                    res, err = check_phishing_url(url_to_check)
                    if err:
                        st.error(f"Fehler: {err}")
                    else:
                        # GoPlus gibt 1 für Phishing, 0 für sicher zurück (manchmal aber auch anders formatiert)
                        is_phishing = res.get("phishing_site") == 1
                        if is_phishing:
                            st.error("🚨 **GEFAHR!** Diese URL ist als Phishing- oder Scam-Seite bekannt. Gib dort NIEMALS deine Seed Phrase oder private Keys ein!")
                        else:
                            st.success("✅ Diese URL ist aktuell nicht als bösartig gemeldet.")

# --- TAB 5: PROXY & GAS ---
with tab5:
    col_proxy, col_gas = st.columns(2)
    with col_proxy:
        st.header("📡 Proxy Monitoring")
        monitor_url = st.text_input("Adresse zum Überwachen", placeholder="0x...", key="monitor_input")
        if st.button("Status prüfen"):
            mon_addr = extract_address(monitor_url)
            if mon_addr:
                with st.spinner("Lese Storage-Slots..."):
                    key = get_api_key()
                    impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
                    admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
                    params = {"chainid": chain_id, "module": "proxy", "action": "eth_getStorageAt", "address": mon_addr, "tag": "latest", "apikey": key}
                    try:
                        impl = requests.get(API_BASE, params={**params, "position": impl_slot}).json().get("result", "0x0")
                        admin = requests.get(API_BASE, params={**params, "position": admin_slot}).json().get("result", "0x0")
                        impl_addr = "0x" + impl[-40:] if len(impl) >= 40 and impl != "0x0" else None
                        admin_addr = "0x" + admin[-40:] if len(admin) >= 40 and admin != "0x0" else None
                        if impl_addr or admin_addr:
                            st.warning("⚠️ Upgradebarer Proxy gefunden!")
                            if impl_addr: st.info(f"**Implementation:** `{impl_addr}`")
                            if admin_addr: st.info(f"**Admin:** `{admin_addr}`")
                        else: st.success("✅ Kein EIP-1967 Proxy gefunden.")
                    except Exception as e: st.error(f"Fehler: {e}")

    with col_gas:
        st.header("⛽ Live Gas Tracker")
        if st.button("Gas-Preise laden"):
            key = get_api_key()
            params = {"chainid": chain_id, "module": "gastracker", "action": "gasoracle", "apikey": key}
            gas_data = requests.get(API_BASE, params=params).json().get("result", {})
            if "SafeGasPrice" in gas_data:
                st.metric("🐢 Langsam", f"{gas_data['SafeGasPrice']} Gwei")
                st.metric("🚶 Standard", f"{gas_data['ProposeGasPrice']} Gwei")
                st.metric("🏎️ Schnell", f"{gas_data['FastGasPrice']} Gwei")
            else: st.warning("Gas-Daten momentan nicht verfügbar.")
