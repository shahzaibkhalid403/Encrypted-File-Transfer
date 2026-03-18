import os
import threading
import requests
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from tkinter import ttk
from flask import Flask, request, jsonify

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend

# =========================
# 🔐 CRYPTO
# =========================
KEY = b'12345678901234567890123456789012'

def encrypt(data):
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(KEY), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    return iv + encryptor.update(data) + encryptor.finalize()

def decrypt(enc):
    iv = enc[:16]
    cipher = Cipher(algorithms.AES(KEY), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(enc[16:]) + decryptor.finalize()

def generate_hmac(data):
    h = hmac.HMAC(KEY, hashes.SHA256())
    h.update(data)
    return h.finalize()

def verify_hmac(data, tag):
    h = hmac.HMAC(KEY, hashes.SHA256())
    h.update(data)
    h.verify(tag)

# =========================
# 🌐 SERVER (BACKGROUND)
# =========================
app = Flask(__name__)
UPLOAD_FOLDER = "storage"

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    tag = request.form['hmac'].encode('latin1')
    enc_data = file.read()

    try:
        verify_hmac(enc_data, tag)
        data = decrypt(enc_data)

        with open(os.path.join(UPLOAD_FOLDER, file.filename), 'wb') as f:
            f.write(data)

        return jsonify({"status": "uploaded"})

    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/download/<filename>', methods=['GET'])
def download(filename):
    path = os.path.join(UPLOAD_FOLDER, filename)

    if not os.path.exists(path):
        return jsonify({"error": "not found"})

    with open(path, 'rb') as f:
        data = f.read()

    enc = encrypt(data)
    tag = generate_hmac(enc)

    return enc + b'--HMAC--' + tag

def run_server():
    app.run(port=5000)

# Start server automatically in background
threading.Thread(target=run_server, daemon=True).start()

# =========================
# 🎨 GUI
# =========================
SERVER_URL = "http://127.0.0.1:5000"

root = tk.Tk()
root.title("🔐 Secure File Transfer System")
root.geometry("600x420")
root.config(bg="#1e1e2f")

title = tk.Label(root, text="Secure File Transfer", font=("Arial", 20, "bold"),
                 bg="#1e1e2f", fg="#00f7ff")
title.pack(pady=20)

status = tk.Label(root, text="Server Starting...", font=("Arial", 10),
                  bg="#1e1e2f", fg="white")
status.pack(pady=5)

progress = ttk.Progressbar(root, orient="horizontal", length=300)
progress.pack(pady=10)

# =========================
# 📤 UPLOAD
# =========================
def upload_file():
    filepath = filedialog.askopenfilename()
    if not filepath:
        return

    try:
        with open(filepath, 'rb') as f:
            data = f.read()

        progress.start()
        root.update()

        enc = encrypt(data)
        tag = generate_hmac(enc)

        files = {'file': (os.path.basename(filepath), enc)}

        res = requests.post(SERVER_URL + "/upload",
                            files=files,
                            data={'hmac': tag.decode('latin1')})

        progress.stop()

        if res.status_code == 200:
            status.config(text="✅ Uploaded Securely", fg="lightgreen")
        else:
            status.config(text="❌ Upload Failed", fg="red")

    except Exception as e:
        progress.stop()
        messagebox.showerror("Error", str(e))

# =========================
# 📥 DOWNLOAD
# =========================
def download_file():
    filename = simpledialog.askstring("Download", "Enter filename:")
    if not filename:
        return

    try:
        progress.start()
        root.update()

        res = requests.get(SERVER_URL + "/download/" + filename)

        progress.stop()

        if res.status_code == 200:
            enc, tag = res.content.split(b'--HMAC--')

            verify_hmac(enc, tag)
            data = decrypt(enc)

            with open("downloaded_" + filename, 'wb') as f:
                f.write(data)

            status.config(text="✅ Downloaded & Verified", fg="lightgreen")

        else:
            status.config(text="❌ File Not Found", fg="red")

    except Exception as e:
        progress.stop()
        messagebox.showerror("Error", str(e))

# =========================
# 🔘 BUTTONS
# =========================
btn_style = {"font": ("Arial", 12, "bold"), "width": 20, "bd": 0}

tk.Button(root, text="📤 Upload File",
          bg="#00c3ff", fg="black",
          command=upload_file, **btn_style).pack(pady=15)

tk.Button(root, text="📥 Download File",
          bg="#00ff9f", fg="black",
          command=download_file, **btn_style).pack(pady=15)

tk.Button(root, text="❌ Exit",
          bg="#ff4d4d", fg="white",
          command=root.quit, **btn_style).pack(pady=15)

footer = tk.Label(root, text="All-in-One Secure Transfer System",
                  bg="#1e1e2f", fg="gray")
footer.pack(side="bottom", pady=10)

status.config(text="✅ Server Running (Background)", fg="lightgreen")

root.mainloop()
