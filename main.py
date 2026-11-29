import os
import sys
import time
import socket
import subprocess

def wait_for_port(port=8501, host="127.0.0.1", timeout=60):
    """Wartet, bis der Streamlit-Server den Port öffnet."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(1)
    return False

def start_streamlit():
    """Startet Streamlit als lokalen Server im Hintergrund."""
    cmd = [
        sys.executable, "-m", "streamlit", "run", "app.py",
        "--server.headless", "true",
        "--server.port", "8501",
        "--server.address", "127.0.0.1",
        "--browser.gatherUsageStats", "false",
    ]
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for_port()

# Einstiegspunkt für python-for-android / Buildozer
if __name__ == "__main__":
    start_streamlit()

    # Android-WebView über python-for-android
    try:
        from android.activity import bind
        from android.webview import WebView
        wv = WebView("http://127.0.0.1:8501")
        wv.show()
        bind(on_activity_result=wv.on_activity_result)
    except ImportError:
        # Nicht-Android: Fallback auf Kivy-WebView
        from kivy.app import App
        from kivy.uix.webview import WebView as KVWebView

        class CryptoApp(App):
            def build(self):
                return KVWebView("http://127.0.0.1:8501")

        CryptoApp().run()
