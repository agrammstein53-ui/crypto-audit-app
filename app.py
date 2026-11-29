import os
import re
import json
import tempfile
from datetime import datetime

import requests
import streamlit as st
from fpdf import FPDF

# -------------------------------------------------------------------
# 1. SETUP & DESIGN
# -------------------------------------------------------------------
st.set_page_config(page_title="Crypto Security Center", page_icon="🛡️", layout="wide")

st.markdown("""
    <style>
    .stMetric { background-color: #1e1e1e; padding: 15px; border-radius: 10px; border: 1px solid #333; }
    .stButton>button { width: 100%; border-radius: 5px; height: 3em; background-color: #4CAF50; color: white; }
    .stButton>button:hover { background-color: #45a049; }
    .risk-high { color: #ff4b4b; font-weight: bold; }
    .risk-low { color: #00cc66; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

API_BASE = "https://api.etherscan.io/v2/api"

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
# 3. API CALLS & ANALYSE FUNKTIONEN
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

@st.cache_data(ttl=60)
def fetch_gas_oracle(chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "gastracker", "action": "gasoracle", "apikey": key}
    res = requests.get(API_BASE, params=params).json()
    return res.get("result", {})

@st.cache_data(ttl=60)
def check_wallet(address: str, chain_id: int):
    key = get_api_key()
    bal_params = {"chainid": chain_id, "module": "account", "action": "balance", "address": address, "tag": "latest", "apikey": key}
    bal_res = requests.get(API_BASE, params=bal_params).json()
    balance_wei = int(bal_res.get("result", 0))
    balance_coin = balance_wei / 10**18

    code_params = {"chainid": chain_id, "module": "proxy", "action": "eth_getCode", "address": address, "tag": "latest", "apikey": key}
    code_res = requests.get(API_BASE, params=code_params).json()
    is_contract = code_res.get("result", "0x") != "0x"

    return {"balance": balance_coin, "is_contract": is_contract}

@st.cache_data(ttl=60)
def check_ownership(address: str, chain_id: int):
    key = get_api_key()
    params = {"chainid": chain_id, "module": "proxy", "action": "eth_call", "to": address, "data": "0x8da5cb5b", "tag": "latest", "apikey": key}
    res = requests.get(API_BASE, params=params).json()
    
    owner_hex = res.get("result", "")
    if not owner_hex or owner_hex == "0x" or len(owner_hex) < 42:
        return None 
    
    owner_addr = "0x" + owner_hex[-40:]
    if owner_addr == "0x0000000000000000000000000000000000000000":
        return "RENOUNCED"
    return owner_addr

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
    
    results = {"vulns": [], "rugs": []}
    for name, pats in vuln_patterns.items():
        hits = sum(len(re.findall(p, source, re.IGNORECASE)) for p in pats)
        if hits: results["vulns"].append({"finding": name, "hits": hits})
    for name, pats in rug_patterns.items():
        hits = sum(len(re.findall(p, source, re.IGNORECASE)) for p in pats)
        if hits: results["rugs"].append({"finding": name, "hits": hits})
    return results

def analyse_bytecode(bytecode: str):
    if not bytecode or len(bytecode) < 130: return None
    tail = bytecode[-64:]
    if tail == "0" * 64: return None
    return "0x" + tail

# -------------------------------------------------------------------
# 4. PDF EXPORT (Bugfix integriert)
# -------------------------------------------------------------------
def generate_pdf(contract_name, address, score, vulns, rugs, owner, bytecode_tail, is_verified):
    pdf = FPDF()
    pdf.add_page()
    
    def add_line(text, height=8, bold=False, italic=False):
        pdf.set_x(pdf.l_margin) 
        pdf.set_font("Arial", 'B' if bold else ('I' if italic else ''), 11)
        width = pdf.w - pdf.l_margin - pdf.r_margin
        pdf.multi_cell(w=width, h=height, text=text)
    
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="Smart Contract Security Report", ln=True, align='C')
    pdf.ln(5)
    
    add_line(f"Contract: {contract_name or 'Unbekannt'}")
    add_line(f"Address: {address}")
    add_line(f"Datum: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    add_line(f"Owner Status: {owner}")
    
    if not is_verified:
        add_line("WARNUNG: Contract ist NICHT VERIFIZIERT! Analyse unvollständig.", height=10, bold=True)
    
    add_line(f"Risiko-Score: {score} / 100", height=10, bold=True)
    pdf.ln(5)
    
    add_line("Sicherheitsluecken (Code):", height=10, bold=True)
    if vulns:
        for f in vulns: add_line(f"- {f['finding']} ({f['hits']} Treffer)")
    else: add_line("- Keine offensichtlichen Luecken.")

    pdf.ln(5)
    add_line("Rugpull-Risiken (Admin-Funktionen):", height=10, bold=True)
    if rugs:
        for f in rugs: add_line(f"- {f['finding']} ({f['hits']} Treffer)")
    else: add_line("- Keine boesartigen Admin-Funktionen gefunden.")
    
    if bytecode_tail:
        pdf.ln(5)
        add_line("Bytecode-Reste:", height=10, bold=True)
        add_line(f"Möglicher Secret-Tail: {bytecode_tail}", height=6)
        
    pdf.ln(10)
    add_line("Disclaimer: Automatisch generiert. Kein Ersatz fuer ein formelles Audit.", height=5, italic=True)
    
    return bytes(pdf.output())

# -------------------------------------------------------------------
# 5. UI / APP LOGIK
# -------------------------------------------------------------------
st.title("🛡️ Crypto Security Center")
st.caption(f"Aktives Netzwerk: **{selected_chain_name}**")

tab1, tab2, tab3 = st.tabs(["🔍 Contract Audit", "📡 Proxy Monitoring", "👛 Wallet & Gas"])

# --- TAB 1: CONTRACT AUDIT ---
with tab1:
    url = st.text_input("Etherscan-Link oder Contract-Adresse", placeholder="https://etherscan.io/address/0x...")
    if st.button("🚀 Audit starten", type="primary"):
        address = extract_address(url or "")
        if not address:
            st.error("❌ Ungültige Adresse.")
        else:
            with st.spinner("Lade Smart Contract Daten..."):
                data, err = fetch_contract(address, chain_id)
                if err: st.error(err)
                else:
                    with st.spinner("Analysiere Code & Blockchain..."):
                        is_verified = bool(data["source"])
                        analysis = analyze_source(data["source"])
                        bytecode_tail = analyse_bytecode(data["creation_bytecode"])
                        owner = check_ownership(address, chain_id)
                        
                        # Risiko berechnen
                        risk = min(100, len(analysis["vulns"]) * 10 + len(analysis["rugs"]) * 20 + (20 if bytecode_tail else 0))
                        if owner and owner != "RENOUNCED": risk = min(100, risk + 10)
                        if not is_verified: risk = min(100, risk + 30) # Unverifiziert = hohes Risiko
                        
                        st.success(f"Analyse abgeschlossen für: **{data['contract_name'] or address}**")
                        
                        if not is_verified:
                            st.error("🚨 **ACHTUNG: Dieser Contract ist NICHT auf Etherscan verifiziert!** Der Quellcode ist unsichtbar. Angreifer verstecken hier oft Honeypots oder Rugpulls. Der Code-Scan konnte nicht durchgeführt werden. Das ist ein massives Risiko!")

                        m1, m2, m3 = st.columns(3)
                        m1.metric("Risiko-Score", f"{risk} / 100")
                        m2.metric("Code-Lücken", len(analysis["vulns"]))
                        m3.metric("Rugpull-Funktionen", len(analysis["rugs"]))
                        
                        # Owner Check
                        st.subheader("👑 Ownership & Admin Check")
                        if owner == "RENOUNCED":
                            st.success("✅ Ownership wurde aufgegeben (Renounced). Sehr sicher!")
                        elif owner:
                            st.warning(f"⚠️ Der Owner ist: `{owner}`. Wenn dieser Key gestohlen wird, kann der Contract übernommen werden.")
                        else:
                            st.info("Keine standardisierte `owner()`-Funktion gefunden.")

                        # Code-Schwachstellen
                        if is_verified:
                            st.subheader("🔎 Code-Schwachstellen")
                            if analysis["vulns"]:
                                for f in analysis["vulns"]: st.warning(f"**{f['finding']}** – {f['hits']} Treffer.")
                            else: st.success("✅ Keine klassischen Lücken gefunden.")

                            # Rugpull-Funktionen
                            st.subheader("🚨 Rugpull / Honeypot Risiken")
                            if analysis["rugs"]:
                                for f in analysis["rugs"]: st.error(f"**{f['finding']}** – {f['hits']} Treffer. (Vorsicht!)")
                            else: st.success("✅ Keine bösartigen Admin-Funktionen (Mint, Blacklist, Pause) gefunden.")

                        if bytecode_tail:
                            st.subheader("🔑 Bytecode-Inspektion")
                            st.code(bytecode_tail)
                            st.info("Mögliches Konstruktor-Argument (z.B. Passwort-Hash oder Adresse) gefunden.")
                        
                        # PDF Export
                        pdf_data = generate_pdf(data['contract_name'], address, risk, analysis["vulns"], analysis["rugs"], owner, bytecode_tail, is_verified)
                        st.download_button("📄 PDF-Report herunterladen", data=pdf_data, file_name=f"audit_{address[:8]}.pdf", mime="application/pdf")

# --- TAB 2: PROXY MONITORING ---
with tab2:
    st.header("Proxy- & Admin-Monitoring")
    st.write("Prüft EIP-1967 Storage-Slots auf Upgradebarkeit.")
    
    monitor_url = st.text_input("Adresse zum Überwachen", placeholder="0x...", key="monitor_input")
    if st.button("📡 Status prüfen"):
        mon_addr = extract_address(monitor_url)
        if not mon_addr:
            st.error("Bitte eine gültige Adresse eingeben.")
        else:
            with st.spinner("Lese Storage-Slots..."):
                key = get_api_key()
                impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
                admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
                params = {"chainid": chain_id, "module": "proxy", "action": "eth_getStorageAt", "address": mon_addr, "tag": "latest", "apikey": key}
                
                try:
                    impl_res = requests.get(API_BASE, params={**params, "position": impl_slot}).json()
                    admin_res = requests.get(API_BASE, params={**params, "position": admin_slot}).json()
                    impl = impl_res.get("result", "0x0")
                    admin = admin_res.get("result", "0x0")
                    impl_addr = "0x" + impl[-40:] if len(impl) >= 40 and impl != "0x0" else None
                    admin_addr = "0x" + admin[-40:] if len(admin) >= 40 and admin != "0x0" else None
                    
                    if impl_addr or admin_addr:
                        st.warning("⚠️ Dieser Contract ist upgradebar (Proxy)!")
                        if impl_addr: st.info(f"**Implementation:** `{impl_addr}`")
                        if admin_addr: st.info(f"**Admin:** `{admin_addr}`")
                        st.markdown("**Risiko:** Ein gestohlener Admin-Key erlaubt es Angreifern, den gesamten Code auszutauschen und Gelder abzuziehen. **Schutz:** Prüfe, ob der Admin ein Multisig (z.B. Safe) ist.")
                    else:
                        st.success("✅ Kein EIP-1967 Proxy gefunden. Contract ist (wahrscheinlich) nicht upgradebar.")
                except Exception as e:
                    st.error(f"Fehler: {e}")

# --- TAB 3: WALLET & GAS ---
with tab3:
    col_gas, col_wallet = st.columns(2)
    
    with col_gas:
        st.header("⛽ Live Gas Tracker")
        st.write(f"Aktuelle Gebühren für **{selected_chain_name}**")
        if st.button("Gas-Preise laden"):
            gas_data = fetch_gas_oracle(chain_id)
            if gas_data and "SafeGasPrice" in gas_data:
                st.metric("🐢 Langsam (Safe)", f"{gas_data['SafeGasPrice']} Gwei")
                st.metric("🚶 Standard (Propose)", f"{gas_data['ProposeGasPrice']} Gwei")
                st.metric("🏎️ Schnell (Fast)", f"{gas_data['FastGasPrice']} Gwei")
            else:
                st.warning("Gas-Daten für dieses Netzwerk momentan nicht verfügbar.")

    with col_wallet:
        st.header("👛 Wallet Analyzer")
        wallet_addr_input = st.text_input("Wallet Adresse prüfen", placeholder="0x...")
        if st.button("Wallet analysieren"):
            w_addr = extract_address(wallet_addr_input)
            if w_addr:
                w_data = check_wallet(w_addr, chain_id)
                st.metric("Guthaben (Nativ)", f"{w_data['balance']:.4f} {selected_chain_name.split(' ')[0]}")
                if w_data["is_contract"]:
                    st.info("🤖 Diese Adresse ist ein **Smart Contract** (keine normale Wallet).")
                else:
                    st.success("👤 Dies ist eine normale Wallet (EOA).")
            else:
                st.error("Ungültige Adresse.")
