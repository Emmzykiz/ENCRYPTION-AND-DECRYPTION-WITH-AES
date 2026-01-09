import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from tkinter import filedialog, messagebox
from tkinterdnd2 import DND_FILES, TkinterDnD
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import os, threading, webbrowser, traceback, datetime

# === CONFIG === #
BLOCK_SIZE = 16
SALT_SIZE = 16
PLACEHOLDER = "Drop a file here or click 'Browse'"

LOG_FILE = "encryption_log.txt"
ERROR_LOG_FILE = "error_log.txt"

# === UTILS === #
def log_operation(message):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as f:
        f.write(f"[{timestamp}] {message}\n")

def log_error(message):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(ERROR_LOG_FILE, "a") as f:
        f.write(f"[{timestamp}] ERROR: {message}\n")

def derive_key(password, salt, key_size):
    return PBKDF2(password, salt, dkLen=key_size // 8, count=200000)

def get_strength(password):
    if len(password) < 6:
        return "Weak", "danger"
    elif len(password) < 10:
        return "Moderate", "warning"
    else:
        return "Strong", "success"

# === ENCRYPT === #
def encrypt_file(filepath, password, key_size, progress):
    try:
        with open(filepath, 'rb') as f:
            plaintext = f.read()

        salt = get_random_bytes(SALT_SIZE)
        key = derive_key(password, salt, key_size)
        cipher = AES.new(key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)

        encrypted_data = salt + cipher.nonce + tag + ciphertext

        default_name = os.path.basename(filepath) + '.enc'
        save_path = filedialog.asksaveasfilename(defaultextension=".enc", initialfile=default_name)

        if save_path:
            with open(save_path, 'wb') as f:
                f.write(encrypted_data)
            messagebox.showinfo("Success", f"Encrypted file saved at:\n{save_path}")
            webbrowser.open(os.path.dirname(save_path))
            log_operation(f"Encryption SUCCESS: {filepath} -> {save_path}")
        else:
            log_operation(f"Encryption CANCELLED: {filepath}")

        reset_fields()
    except Exception as e:
        err_msg = traceback.format_exc()
        messagebox.showerror("Error", f"Encryption failed:\n{e}")
        log_operation(f"Encryption FAILED: {filepath} - {e}")
        log_error(err_msg)
    finally:
        progress.stop()

# === DECRYPT === #
def decrypt_file(filepath, password, key_size, progress):
    try:
        with open(filepath, 'rb') as f:
            data = f.read()

        salt = data[:SALT_SIZE]
        nonce = data[SALT_SIZE:SALT_SIZE+16]
        tag = data[SALT_SIZE+16:SALT_SIZE+32]
        ciphertext = data[SALT_SIZE+32:]

        key = derive_key(password, salt, key_size)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)

        default_name = os.path.basename(filepath).replace('.enc', '') + '.dec'
        save_path = filedialog.asksaveasfilename(defaultextension=".dec", initialfile=default_name)

        if save_path:
            with open(save_path, 'wb') as f:
                f.write(plaintext)
            messagebox.showinfo("Success", f"Decrypted file saved at:\n{save_path}")
            webbrowser.open(os.path.dirname(save_path))
            log_operation(f"Decryption SUCCESS: {filepath} -> {save_path}")
        else:
            log_operation(f"Decryption CANCELLED: {filepath}")

        reset_fields()
    except ValueError:
        messagebox.showerror("Error", "Wrong password or file has been tampered with.")
        log_operation(f"Decryption FAILED (Wrong password or tampering): {filepath}")
        log_error(f"Decryption failed due to wrong password or tampering for file: {filepath}")
    except Exception as e:
        err_msg = traceback.format_exc()
        messagebox.showerror("Error", f"Decryption failed:\n{e}")
        log_operation(f"Decryption FAILED: {filepath} - {e}")
        log_error(err_msg)
    finally:
        progress.stop()

# === GUI === #
app = TkinterDnD.Tk()
style = ttk.Style("darkly")
app.title("AES File Encryption Tool by Aboyi Israel Onyila")
app.iconbitmap("secureaes_icon.ico")
app.geometry("600x460")  # Increased height for status label

file_var = ttk.StringVar()
pass_var = ttk.StringVar()
key_var = ttk.StringVar(value="256")
strength_var = ttk.StringVar(value="")
status_var = ttk.StringVar(value="Ready")  # <-- New status label variable
password_shown = False  # Track password visibility state

# === THEME TOGGLE === #
def toggle_theme():
    style.theme_use("flatly" if style.theme.name == "darkly" else "darkly")

# === PLACEHOLDER LOGIC === #
def set_placeholder():
    if not file_var.get():
        entry.delete(0, 'end')
        entry.insert(0, PLACEHOLDER)
        entry.config(foreground="gray", justify="center", font=("Arial", 10, "italic"))

def clear_placeholder(event):
    if file_var.get() == PLACEHOLDER:
        file_var.set("")
        entry.delete(0, 'end')
        entry.config(foreground="black", justify="left", font=("Arial", 10, "normal"))

def reset_placeholder(event=None):
    if not file_var.get():
        set_placeholder()

def reset_fields():
    file_var.set("")
    pass_var.set("")
    set_placeholder()
    # Reset password visibility if toggled on
    global password_shown
    if password_shown:
        toggle_password_visibility()
    status_var.set("Ready")  # Reset status on reset

# === DRAG & DROP === #
def on_drop(event):
    file_path = event.data.strip('{}')
    file_var.set(file_path)
    entry.delete(0, 'end')
    entry.insert(0, file_path)
    entry.config(foreground="black", justify="left", font=("Arial", 10, "normal"))

# === PASSWORD STRENGTH === #
def update_strength(*args):
    level, style_val = get_strength(pass_var.get())
    strength_var.set(f"Strength: {level}")
    strength_label.config(bootstyle=style_val)

# === PASSWORD VISIBILITY TOGGLE === #
def toggle_password_visibility():
    global password_shown
    if password_shown:
        pass_entry.config(show='*')
        toggle_pass_btn.config(text="Show")
        password_shown = False
    else:
        pass_entry.config(show='')
        toggle_pass_btn.config(text="Hide")
        password_shown = True

# === VALIDATE AND RUN === #
def validate_and_run(action, filepath, password, key_size, progress):
    if not filepath or not os.path.exists(filepath):
        messagebox.showwarning("Warning", "Please select a valid file before proceeding!")
        log_operation(f"{action.__name__.upper()} FAILED: No valid file selected")
        status_var.set("Ready")
        return

    if not password.strip():
        messagebox.showwarning("Warning", "Password cannot be empty!")
        log_operation(f"{action.__name__.upper()} FAILED: Empty password for file {filepath}")
        status_var.set("Ready")
        return

    status_var.set(f"{action.__name__.replace('_file','').capitalize()}ing...")  # Encrypting... or Decrypting...
    progress.start(10)
    threading.Thread(target=threaded_action_wrapper, args=(action, filepath, password, key_size, progress)).start()

def threaded_action_wrapper(action, filepath, password, key_size, progress):
    try:
        action(filepath, password, key_size, progress)
        status_var.set("Done")
    except Exception:
        status_var.set("Error")
        raise
    finally:
        progress.stop()

# === LAYOUT === #
ttk.Label(app, text="Select File:").pack(pady=5)

entry = ttk.Entry(app, textvariable=file_var, width=60)
entry.pack(pady=5)
entry.drop_target_register(DND_FILES)
entry.dnd_bind('<<Drop>>', on_drop)
entry.bind("<FocusIn>", clear_placeholder)
entry.bind("<FocusOut>", reset_placeholder)
set_placeholder()

ttk.Button(app, text="Browse",
    command=lambda: [file_var.set(filedialog.askopenfilename()), entry.config(foreground="black", justify="left", font=("Arial", 10, "normal"))],
    bootstyle="info").pack(pady=5)

ttk.Label(app, text="Password:").pack(pady=5)

pass_frame = ttk.Frame(app)
pass_frame.pack()

pass_entry = ttk.Entry(pass_frame, textvariable=pass_var, show='*', width=37)
pass_entry.pack(side="left")
pass_var.trace_add('write', update_strength)

toggle_pass_btn = ttk.Button(pass_frame, text="Show", width=6, command=toggle_password_visibility)
toggle_pass_btn.pack(side="left", padx=5)

strength_label = ttk.Label(app, textvariable=strength_var)
strength_label.pack()

frame = ttk.Frame(app)
frame.pack(pady=5)
ttk.Label(frame, text="Key Size:").pack(side="left", padx=5)
ttk.OptionMenu(frame, key_var, "256", "128", "192", "256").pack(side="left")

progress = ttk.Progressbar(app, bootstyle="striped", mode="indeterminate")
progress.pack(fill='x', padx=20, pady=10)

# New status label just below progress bar
status_label = ttk.Label(app, textvariable=status_var, font=("Arial", 10))
status_label.pack(pady=(0, 10))

button_frame = ttk.Frame(app)
button_frame.pack(pady=10)

ttk.Button(button_frame, text="Encrypt", bootstyle="success",
    command=lambda: validate_and_run(encrypt_file, file_var.get(), pass_var.get(), int(key_var.get()), progress))\
    .grid(row=0, column=0, padx=10)

ttk.Button(button_frame, text="Decrypt", bootstyle="primary",
    command=lambda: validate_and_run(decrypt_file, file_var.get(), pass_var.get(), int(key_var.get()), progress))\
    .grid(row=0, column=1, padx=10)

ttk.Button(app, text="Toggle Theme", bootstyle="secondary", command=toggle_theme).pack(pady=10)

ttk.Label(app, text="© 2025 Aboyi Israel Onyila", font=("Arial", 8)).pack(side="bottom", pady=5)

app.mainloop()
