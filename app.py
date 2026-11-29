
import os
import re
import json
import tempfile
from datetime import datetime

import requests
import streamlit as st
from fpdf import FPDF

# -------------------------------------------------------------------
# 1. SETUP & DESIGN (Feature: Besseres UI)
# -------------------------------------------------------------------
st.set_page_config(page_title="Crypto Security Audit", page_icon="🛡️", layout="wide")

# Custom CSS für ein "Security-Dashboard" Aussehen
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
# 2. DATEN ABRUFEN & ANALYSE
# -------------------------------------------------------------------
@st.cache_data(ttl=300) # Cached für 5 Minuten
def fetch_contract(address: str, chain_id: int):
    key = get_api_key()
    if not key: return None, "Kein API-Key konfiguriert."
    params = {"chainid": chain_id, "module": "contract", "apikey": key}
    try:
        src_res = requests.get(API_BASE, params={**params, "action": "getsourcecode", "address": address}).json()
        abi_res = requests.get(API_BASE, params={**params, "action": "getabi", "address": address}).json()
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

def local_static_scan(source: str):
    patterns = {
        "Reentrancy-Risiko (Call vor State-Update)": [r"\.call\{.*\}\(", r"\.call\("],
        "Unprotected Selfdestruct": [r"selfdestruct\s*\(", r"suicide\s*\("],
        "Delegatecall zu externer Adresse": [r"delegatecall\s*\("],
        "Tx.origin-Authentifizierung": [r"tx\.origin"],
    }
    findings = []
    for name, pats in patterns.items():
        hits = sum(len(re.findall(p, source, re.IGNORECASE)) for p in pats)
        if hits: findings.append({"finding": name, "hits": hits})
    return findings

def analyse_bytecode(bytecode: str):
    if not bytecode or len(bytecode) < 130: return None
    tail = bytecode[-64:]
    if tail == "0" * 64: return None
    return "0x" + tail

# -------------------------------------------------------------------
# 3. MONITORING (Feature: Proxy & Ownership Check)
# -------------------------------------------------------------------
def check_proxy_and_owner(address: str, chain_id: int):
    key = get_api_key()
    if not key: return None, "Kein API-Key."
    
    # EIP-1967 Implementation Slot & Admin Slot
    impl_slot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    admin_slot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
    params = {"chainid": chain_id, "module": "proxy", "action": "eth_getStorageAt", "address": address, "tag": "latest", "apikey": key}

    try:
        impl_res = requests.get(API_BASE, params={**params, "position": impl_slot}).json()
        admin_res = requests.get(API_BASE, params={**params, "position": admin_slot}).json()
        
        impl = impl_res.get("result", "0x0")
        admin = admin_res.get("result", "0x0")
        
        # Konvertiere 32-Byte Hex zu Adresse
        impl_addr = "0x" + impl[-40:] if len(impl) >= 40 and impl != "0x0" else None
        admin_addr = "0x" + admin[-40:] if len(admin) >= 40 and admin != "0x0" else None
        
        return {"implementation": impl_addr, "admin": admin_addr}, None
    except Exception as e:
        return None, f"Fehler beim Monitoring: {e}"

# -------------------------------------------------------------------
# 4. PDF EXPORT (Feature: Report Export)
# -------------------------------------------------------------------
def generate_pdf(contract_name, address, score, findings, bytecode_tail):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    
    # Header
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="Crypto Security Audit Report", ln=True, align='C')
    pdf.ln(10)
    
    # Meta
    pdf.set_font("Arial", size=11)
    pdf.cell(200, 10, txt=f"Contract: {contract_name}", ln=True)
    pdf.cell(200, 10, txt=f"Address: {address}", ln=True)
    pdf.cell(200, 10, txt=f"Datum: {datetime.now().strftime('%Y-%m-%d %H:%M')}", ln=True)
    
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(200, 10, txt=f"Risiko-Score: {score} / 100", ln=True)
    pdf.ln(5)
    
    # Findings
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(200, 10, txt="Statische Befunde:", ln=True)
    pdf.set_font("Arial", size=11)
    if findings:
        for f in findings:
            pdf.multi_cell(0, 8, txt=f"- {f['finding']} ({f['hits']} Treffer)")
    else:
        pdf.cell(200, 10, txt="- Keine schwerwiegenden Muster gefunden.", ln=True)
    
    if bytecode_tail:
        pdf.ln(5)
        pdf.set_font("Arial", 'B', 12)
        pdf.cell(200, 10, txt="Bytecode / Konstruktor-Reste:", ln=True)
        pdf.set_font("Arial", size=10)
        pdf.multi_cell(0, 8, txt=f"Möglicher Secret-Tail: {bytecode_tail}")
        
    pdf.ln(10)
    pdf.set_font("Arial", 'I', 9)
    pdf.multi_cell(0, 5, txt="Disclaimer: Dieser Report wurde automatisch generiert. Er ersetzt kein formelles Smart Contract Audit.")
    
    return pdf.output(dest="S").encode("latin-1", errors="replace")

# -------------------------------------------------------------------
# 5. UI / APP LOGIK
# -------------------------------------------------------------------
st.title("🛡️ Crypto Security Center")
st.caption("Smart Contract Audit & Live Monitoring")

tab1, tab2 = st.tabs(["🔍 Contract Scanner", "📡 Live Monitoring (Proxy/Admin)"])

with tab1:
    col1, col2 = st.columns([3, 1])
    with col1:
        url = st.text_input("Etherscan-Link oder Contract-Adresse", placeholder="https://etherscan.io/address/0x...")
    with col2:
        chain_id = st.number_input("Chain ID", min_value=1, value=1, help="1 = Ethereum, 137 = Polygon, 42161 = Arbitrum")

    if st.button("🚀 Audit starten", type="primary"):
        address = extract_address(url or "")
        if not address:
            st.error("❌ Ungültige Adresse. Bitte Etherscan-Link oder 0x-Adresse eingeben.")
        else:
            with st.spinner("Lade Daten und analysiere ..."):
                data, err = fetch_contract(address, chain_id)
                if err: st.error(err)
                else:
                    # Analyse
                    static_findings = local_static_scan(data["source"])
                    bytecode_tail = analyse_bytecode(data["creation_bytecode"])
                    risk = min(100, len(static_findings) * 15 + (20 if bytecode_tail else 0))
                    
                    # Ergebnisse anzeigen
                    st.success(f"Analyse abgeschlossen für: **{data['contract_name'] or address}**")
                    
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Risiko-Score", f"{risk} / 100")
                    m2.metric("Gefundene Muster", len(static_findings))
                    m3.metric("Verifizierter Code", "Ja" if data["source"] else "Nein")
                    
                    st.subheader("🔎 Befunde")
                    if static_findings:
                        for f in static_findings:
                            st.warning(f"**{f['finding']}** – {f['hits']} Treffer im Code.")
                    else:
                        st.success("✅ Keine offensichtlichen statischen Schwachstellen gefunden.")

                    if bytecode_tail:
                        st.subheader("🔑 Bytecode-Inspektion")
                        st.code(bytecode_tail)
                        st.info("Mögliches Konstruktor-Argument (z.B. Passwort-Hash) gefunden. Angreifer können dies auslesen!")
                    
                    # PDF Download Button
                    pdf_data = generate_pdf(data['contract_name'], address, risk, static_findings, bytecode_tail)
                    st.download_button(
                        label="📄 PDF-Report herunterladen",
                        data=pdf_data,
                        file_name=f"audit_{address[:8]}.pdf",
                        mime="application/pdf"
                    )

with tab2:
    st.header("Proxy- & Admin-Monitoring")
    st.write("Prüft, ob ein Contract upgradebar (Proxy) ist und wer die Admin-Rechte besitzt. Ein kompromittierter Admin-Key ist eine der häufigsten Angriffsvektoren.")
    
    monitor_url = st.text_input("Adresse zum Überwachen", placeholder="0x...")
    if st.button("📡 Status prüfen"):
        mon_addr = extract_address(monitor_url)
        if not mon_addr:
            st.error("Bitte eine gültige Adresse eingeben.")
        else:
            with st.spinner("Prüfe Storage-Slots (EIP-1967) ..."):
                res, err = check_proxy_and_owner(mon_addr, chain_id)
                if err:
                    st.error(err)
                else:
                    if res["implementation"] or res["admin"]:
                        st.warning("⚠️ Dieser Contract scheint ein Upgradeable Proxy zu sein!")
                        if res["implementation"]:
                            st.info(f"**Implementation Contract:** `{res['implementation']}`")
                        if res["admin"]:
                            st.info(f"**Admin (ProxyAdmin):** `{res['admin']}`")
                        st.markdown("""
                        **Angreifer-Perspektive:** Wenn der Admin-Key (oder das Multisig) kompromittiert wird, kann der Angreifer eine bösartige Implementierung deployen und alle Gelder abziehen. 
                        **Schutz:** Stelle sicher, dass der Admin ein sicheres Multisig (z.B. Gnosis Safe) mit Timelock ist.
                        """)
                    else:
                        st.success("✅ Kein EIP-1967 Proxy-Muster gefunden. Der Contract ist (höchstwahrscheinlich) nicht upgradebar.")
                        st.caption("Hinweis: Es gibt auch ältere Proxy-Muster (z.B. EIP-1167), die hier nicht erkannt werden.")
