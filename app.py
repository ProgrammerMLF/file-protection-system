import os
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import socket
import struct
import time
from datetime import datetime
from crypto_core import encrypt_file, decrypt_file
import webbrowser

class ModernFileProtectApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.server_thread = None
        self.server_stop_flag = False
        self.title("SecureFile Software - Advanced File Protection")
        self.geometry("800x600")
        self.resizable(True, True)
        self.last_encrypted_file = None
        self.center_window()
        
        # Configure styles
        self.configure_styles()
        
        # Setup UI
        self.setup_ui()
        
        # Job control
        self.worker_thread = None
        self.stop_flag = False
        
        # History tracking
        self.history = []
        
    def center_window(self):
        """Center the window on the screen"""
        self.update_idletasks()
        width = self.winfo_width()
        height = self.winfo_height()
        x = (self.winfo_screenwidth() // 2) - (width // 2)
        y = (self.winfo_screenheight() // 2) - (height // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")
        
    def configure_styles(self):
        """Configure modern styling for the application"""
        style = ttk.Style(self)
        style.theme_use("clam")
        
        # Configure colors
        self.bg_color = "#f5f6fa"
        self.primary_color = "#4834d4"
        self.secondary_color = "#686de0"
        self.accent_color = "#ff9f43"
        self.success_color = "#2ecc71"
        self.error_color = "#e74c3c"
        self.text_color = "#2c3e50"
        
        # Configure main window
        self.configure(bg=self.bg_color)
        
        # Configure styles
        style.configure("TFrame", background=self.bg_color)
        style.configure("TLabel", background=self.bg_color, foreground=self.text_color)
        style.configure("TButton", 
                        background=self.primary_color, 
                        foreground="white",
                        focuscolor=style.configure("TButton"),
                        borderwidth=1,
                        font=("Segoe UI", 10))
        style.map("TButton",
                 background=[("active", self.secondary_color)],
                 focuscolor=[("active", self.secondary_color)])
                 
        style.configure("Primary.TButton", 
                        background=self.primary_color, 
                        foreground="white",
                        font=("Segoe UI", 10, "bold"))
        style.map("Primary.TButton",
                 background=[("active", self.secondary_color)])
                 
        style.configure("Accent.TButton", 
                        background=self.accent_color, 
                        foreground="white",
                        font=("Segoe UI", 10))
        style.map("Accent.TButton",
                 background=[("active", "#ffaf53")])
                 
        style.configure("TNotebook", background=self.bg_color, borderwidth=0)
        style.configure("TNotebook.Tab", 
                       background="#dcdde1", 
                       padding=[15, 5],
                       font=("Segoe UI", 10))
        style.map("TNotebook.Tab", 
                 background=[("selected", self.primary_color), ("active", self.secondary_color)],
                 foreground=[("selected", "white"), ("active", "white")])
                 
        style.configure("TEntry", 
                       fieldbackground="white",
                       borderwidth=1,
                       focusthickness=1,
                       focuscolor=self.primary_color)
                       
        style.configure("TProgressbar", 
                       thickness=20, 
                       background=self.primary_color,
                       troughcolor="#dcdde1")
                       
        style.configure("Header.TLabel", 
                       background=self.primary_color,
                       foreground="white",
                       font=("Segoe UI", 12, "bold"),
                       padding=10)
                       
        style.configure("Status.TLabel", 
                       background="#dfe6e9",
                       foreground=self.text_color,
                       font=("Segoe UI", 9),
                       padding=5)
                       
        style.configure("History.TFrame", 
                       background="white",
                       relief="solid",
                       borderwidth=1)
        
    def setup_ui(self):
        """Setup the main user interface"""
        # Main container with padding
        main_container = ttk.Frame(self, padding="10")
        main_container.pack(fill=tk.BOTH, expand=True)
        
        # Header
        header_frame = ttk.Frame(main_container)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(header_frame, 
                 text="SecureFile Software", 
                 style="Header.TLabel").pack(fill=tk.X)
                 
        # Create notebook (tabs)
        self.notebook = ttk.Notebook(main_container)
        self.encrypt_tab = ttk.Frame(self.notebook, padding=10)
        self.decrypt_tab = ttk.Frame(self.notebook, padding=10)
        self.history_tab = ttk.Frame(self.notebook, padding=10)
        
        self.notebook.add(self.encrypt_tab, text="🔒 Encrypt")
        self.notebook.add(self.decrypt_tab, text="🔓 Decrypt")
        self.notebook.add(self.history_tab, text="📋 History")
        
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Build tabs
        self.build_encrypt_tab()
        self.build_decrypt_tab()
        self.build_history_tab()
        
        # Status bar
        status_frame = ttk.Frame(main_container, style="Status.TFrame")
        status_frame.pack(fill=tk.X, pady=(10, 0))
        
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(status_frame, 
                 textvariable=self.status_var, 
                 style="Status.TLabel").pack(side=tk.LEFT)
                 
        # Version info
        ttk.Label(status_frame, 
                 text="v2.0 © 2025 SecureFile Software", 
                 style="Status.TLabel").pack(side=tk.RIGHT)
        
    def create_section(self, parent, title):
        """Create a titled section frame"""
        section = ttk.LabelFrame(parent, text=title, padding=10)
        section.pack(fill=tk.X, pady=5)
        return section
        
    def build_encrypt_tab(self):
        """Build the encryption tab"""
        # File selection section
        file_section = self.create_section(self.encrypt_tab, "File Selection")
        
        ttk.Label(file_section, text="File to Encrypt:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.enc_file_var = tk.StringVar()
        file_entry = ttk.Entry(file_section, textvariable=self.enc_file_var, width=60)
        file_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(file_section, text="Browse", command=lambda: self.choose_file(self.enc_file_var, True)).grid(row=0, column=2, padx=5, pady=5)
        
        file_section.columnconfigure(1, weight=1)
        
        # Security section
        security_section = self.create_section(self.encrypt_tab, "Security Settings")
        
        ttk.Label(security_section, text="Passphrase:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.enc_pass_var = tk.StringVar()
        pass_entry = ttk.Entry(security_section, textvariable=self.enc_pass_var, width=40, show="•")
        pass_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.W)
        
        # Show password checkbox
        self.show_pass = tk.BooleanVar()
        ttk.Checkbutton(security_section, text="Show passphrase", variable=self.show_pass,
                       command=lambda: pass_entry.config(show="" if self.show_pass.get() else "•")).grid(row=0, column=2, padx=5, pady=5)
        
        ttk.Label(security_section, text="Encryption Mode:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.enc_mode_var = tk.StringVar(value="keystream")
        mode_frame = ttk.Frame(security_section)
        mode_frame.grid(row=1, column=1, columnspan=2, sticky=tk.W, padx=5, pady=5)
        ttk.Radiobutton(mode_frame, text="Keystream (improved Vigenère)", variable=self.enc_mode_var, value="keystream").pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(mode_frame, text="AES-GCM (modern)", variable=self.enc_mode_var, value="aesgcm").pack(side=tk.LEFT, padx=5)
        
        # Action buttons
        action_section = self.create_section(self.encrypt_tab, "Actions")
        
        btn_frame = ttk.Frame(action_section)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Encrypt", style="Primary.TButton", 
                  command=self.encrypt_start).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Cancel", command=self.cancel_job).pack(side=tk.LEFT, padx=5)
        
        # Progress bar
        self.encrypt_pb = ttk.Progressbar(action_section, mode="indeterminate")
        self.encrypt_pb.pack(fill=tk.X, pady=5)
        
        # Network Send Section
        network_section = self.create_section(self.encrypt_tab, "Network Transfer")
        
        ttk.Label(network_section, text="Send to Receiver:").grid(row=0, column=0, sticky=tk.W, pady=5)
        
        send_frame = ttk.Frame(network_section)
        send_frame.grid(row=0, column=1, columnspan=2, sticky=tk.W, padx=5, pady=5)
        
        ttk.Label(send_frame, text="IP:").pack(side=tk.LEFT)
        self.send_ip_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(send_frame, textvariable=self.send_ip_var, width=15).pack(side=tk.LEFT, padx=5)
        
        ttk.Label(send_frame, text="Port:").pack(side=tk.LEFT)
        self.send_port_var = tk.StringVar(value="9009")
        ttk.Entry(send_frame, textvariable=self.send_port_var, width=8).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(send_frame, text="Send Last Encrypted File", style="Accent.TButton",
                  command=self.send_file_start).pack(side=tk.LEFT, padx=5)
        
    def build_decrypt_tab(self):
        """Build the decryption tab"""
        # File selection section
        file_section = self.create_section(self.decrypt_tab, "File Selection")
        
        ttk.Label(file_section, text="Encrypted File (.vg64):").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.dec_file_var = tk.StringVar()
        file_entry = ttk.Entry(file_section, textvariable=self.dec_file_var, width=60)
        file_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(file_section, text="Browse", command=lambda: self.choose_file(self.dec_file_var, False)).grid(row=0, column=2, padx=5, pady=5)
        
        # Output directory
        ttk.Label(file_section, text="Output Directory:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.dec_outdir_var = tk.StringVar(value=os.getcwd())
        outdir_entry = ttk.Entry(file_section, textvariable=self.dec_outdir_var, width=60)
        outdir_entry.grid(row=1, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(file_section, text="Browse", command=lambda: self.choose_dir(self.dec_outdir_var)).grid(row=1, column=2, padx=5, pady=5)
        
        file_section.columnconfigure(1, weight=1)
        
        # Security section
        security_section = self.create_section(self.decrypt_tab, "Security Settings")
        
        ttk.Label(security_section, text="Passphrase:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.dec_pass_var = tk.StringVar()
        pass_entry = ttk.Entry(security_section, textvariable=self.dec_pass_var, width=40, show="•")
        pass_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.W)
        
        # Show password checkbox
        self.show_dec_pass = tk.BooleanVar()
        ttk.Checkbutton(security_section, text="Show passphrase", variable=self.show_dec_pass,
                       command=lambda: pass_entry.config(show="" if self.show_dec_pass.get() else "•")).grid(row=0, column=2, padx=5, pady=5)
        
        # Action buttons
        action_section = self.create_section(self.decrypt_tab, "Actions")
        
        btn_frame = ttk.Frame(action_section)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="Decrypt", style="Primary.TButton", 
                  command=self.decrypt_start).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Cancel", command=self.cancel_job).pack(side=tk.LEFT, padx=5)
        
        # Progress bar
        self.decrypt_pb = ttk.Progressbar(action_section, mode="indeterminate")
        self.decrypt_pb.pack(fill=tk.X, pady=5)
        
        # Network Receive Section
        network_section = self.create_section(self.decrypt_tab, "Network Receiver")
        
        ttk.Label(network_section, text="Receiver Server:").grid(row=0, column=0, sticky=tk.W, pady=5)
        
        recv_frame = ttk.Frame(network_section)
        recv_frame.grid(row=0, column=1, columnspan=2, sticky=tk.W, padx=5, pady=5)
        
        ttk.Label(recv_frame, text="Port:").pack(side=tk.LEFT)
        self.recv_port_var = tk.StringVar(value="9009")
        ttk.Entry(recv_frame, textvariable=self.recv_port_var, width=8).pack(side=tk.LEFT, padx=5)
        
        ttk.Label(recv_frame, text="Save to:").pack(side=tk.LEFT)
        self.recv_dir_var = tk.StringVar(value=os.path.join(os.getcwd(), "Received"))
        ttk.Entry(recv_frame, textvariable=self.recv_dir_var, width=30).pack(side=tk.LEFT, padx=5)
        
        server_btn_frame = ttk.Frame(network_section)
        server_btn_frame.grid(row=1, column=1, columnspan=2, sticky=tk.W, padx=5, pady=5)
        
        self.start_server_btn = ttk.Button(server_btn_frame, text="Start Server", style="Accent.TButton",
                                          command=self.start_server)
        self.start_server_btn.pack(side=tk.LEFT, padx=5)
        
        self.stop_server_btn = ttk.Button(server_btn_frame, text="Stop Server", 
                                         command=self.stop_server, state=tk.DISABLED)
        self.stop_server_btn.pack(side=tk.LEFT, padx=5)
        
        # Server status
        self.server_status_var = tk.StringVar(value="Server not running")
        ttk.Label(network_section, textvariable=self.server_status_var, 
                 foreground="gray").grid(row=2, column=1, sticky=tk.W, padx=5, pady=5)
        
    def build_history_tab(self):
        """Build the history/activity tab"""
        # History section
        history_section = self.create_section(self.history_tab, "Recent Activities")
        
        # Create treeview for history
        columns = ("timestamp", "operation", "filename", "status")
        self.history_tree = ttk.Treeview(history_section, columns=columns, show="headings", height=15)
        
        # Define headings
        self.history_tree.heading("timestamp", text="Timestamp")
        self.history_tree.heading("operation", text="Operation")
        self.history_tree.heading("filename", text="Filename")
        self.history_tree.heading("status", text="Status")
        
        # Define columns
        self.history_tree.column("timestamp", width=150)
        self.history_tree.column("operation", width=100)
        self.history_tree.column("filename", width=250)
        self.history_tree.column("status", width=100)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(history_section, orient=tk.VERTICAL, command=self.history_tree.yview)
        self.history_tree.configure(yscrollcommand=scrollbar.set)
        
        # Pack tree and scrollbar
        self.history_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Action buttons for history
        action_frame = ttk.Frame(history_section)
        action_frame.pack(fill=tk.X, pady=5)
        
        ttk.Button(action_frame, text="Clear History", command=self.clear_history).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_frame, text="Export History", command=self.export_history).pack(side=tk.LEFT, padx=5)
        ttk.Button(action_frame, text="Open File Location", command=self.open_file_location).pack(side=tk.LEFT, padx=5)
        
    def add_history_record(self, operation, filename, status):
        """Add a record to the history"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.history.append((timestamp, operation, filename, status))
        self.history_tree.insert("", tk.END, values=(timestamp, operation, filename, status))
        
    def clear_history(self):
        """Clear the history"""
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        self.history = []
        
    def export_history(self):
        """Export history to a CSV file"""
        filename = filedialog.asksaveasfilename(
            title="Export History",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if filename:
            try:
                with open(filename, 'w') as f:
                    f.write("Timestamp,Operation,Filename,Status\n")
                    for record in self.history:
                        f.write(f"{record[0]},{record[1]},{record[2]},{record[3]}\n")
                messagebox.showinfo("Success", f"History exported to {filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export history: {str(e)}")
                
    def open_file_location(self):
        """Open the location of the selected file"""
        selection = self.history_tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a record first")
            return
            
        item = self.history_tree.item(selection[0])
        filename = item['values'][2]  # Filename is at index 2
        
        # Try to open the file location
        if os.path.exists(filename):
            webbrowser.open(os.path.dirname(filename))
        else:
            messagebox.showerror("Error", "File no longer exists")
    
    # ------------- Common widgets -------------
    def choose_file(self, var, for_encrypt=True):
        if for_encrypt:
            path = filedialog.askopenfilename(title="Select file to encrypt")
        else:
            path = filedialog.askopenfilename(title="Select .vg64 file", filetypes=[("VGen files", "*.vg64"), ("All files", "*.*")])
        if path:
            var.set(path)

    def choose_dir(self, var):
        path = filedialog.askdirectory(title="Select Output Directory")
        if path:
            var.set(path)

    def set_status(self, text):
        self.status_var.set(text)
        self.update_idletasks()

    def start_thread(self, target):
        if self.worker_thread and self.worker_thread.is_alive():
            messagebox.showerror("Error", "A job is already running. Please cancel first.")
            return
        self.stop_flag = False
        self.worker_thread = threading.Thread(target=target, daemon=True)
        self.worker_thread.start()
        self.after(200, self.poll_thread)

    def poll_thread(self):
        if self.worker_thread and self.worker_thread.is_alive():
            self.after(200, self.poll_thread)
        else:
            self.encrypt_pb.stop()
            self.decrypt_pb.stop()
            self.encrypt_pb["value"] = 0
            self.decrypt_pb["value"] = 0
            self.set_status("Ready")

    def cancel_job(self):
        self.stop_flag = True
        self.set_status("Cancelling...")

    # ------------- Worker methods -------------
    def encrypt_start(self):
        path = self.enc_file_var.get().strip()
        passwd = self.enc_pass_var.get()
        mode = self.enc_mode_var.get()
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "Please select a valid file to encrypt")
            return
        if not passwd:
            messagebox.showerror("Error", "Please enter a passphrase")
            return
        self.encrypt_pb.start()
        self.set_status("Encrypting...")
        self.start_thread(lambda: self.encrypt_worker(path, passwd, mode))

    def encrypt_worker(self, path, passwd, mode):
        try:
            out_path = path + ".vg64"
            self.last_encrypted_file = out_path
            encrypt_file(path, out_path, passwd, mode=mode)
            self.set_status(f"Encrypted: {os.path.basename(out_path)}")
            self.add_history_record("Encrypt", os.path.basename(out_path), "Success")
            messagebox.showinfo("Done", f"Encrypted file saved:\n{out_path}")
        except Exception as e:
            self.set_status("Error")
            self.add_history_record("Encrypt", os.path.basename(path), f"Error: {str(e)}")
            messagebox.showerror("Error", str(e))

    def decrypt_start(self):
        path = self.dec_file_var.get().strip()
        passwd = self.dec_pass_var.get()
        out_dir = self.dec_outdir_var.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", "Please select a valid .vg64 file")
            return
        if not passwd:
            messagebox.showerror("Error", "Please enter a passphrase")
            return
        if not os.path.isdir(out_dir):
            messagebox.showerror("Error", "Please select a valid output directory")
            return
        self.decrypt_pb.start()
        self.set_status("Decrypting...")
        self.start_thread(lambda: self.decrypt_worker(path, out_dir, passwd))

    def decrypt_worker(self, path, out_dir, passwd):
        try:
            out_path = decrypt_file(path, out_dir, passwd)
            self.set_status(f"Decrypted: {os.path.basename(out_path)}")
            self.add_history_record("Decrypt", os.path.basename(out_path), "Success")
            messagebox.showinfo("Done", f"Decrypted file saved:\n{out_path}")
        except Exception as e:
            self.set_status("Error")
            self.add_history_record("Decrypt", os.path.basename(path), f"Error: {str(e)}")
            messagebox.showerror("Error", str(e))

    def send_file_start(self):
        if not self.last_encrypted_file or not os.path.exists(self.last_encrypted_file):
            messagebox.showerror("Error", "No encrypted file to send. Encrypt first.")
            return
        ip = self.send_ip_var.get().strip()
        try:
            port = int(self.send_port_var.get())
        except ValueError:
            messagebox.showerror("Error", "Invalid port number")
            return
        self.encrypt_pb.start()
        self.set_status(f"Sending file to {ip}:{port} ...")
        self.start_thread(lambda: self.send_file_worker(ip, port))

    def send_file_worker(self, ip, port):
        try:
            path = self.last_encrypted_file
            filename = os.path.basename(path).encode("utf-8")
            filesize = os.path.getsize(path)
            with socket.socket() as s:
                s.connect((ip, port))
                # send filename length
                s.sendall(struct.pack(">I", len(filename)))
                s.sendall(filename)
                # send file size
                s.sendall(struct.pack(">Q", filesize))
                # send file data
                with open(path, "rb") as f:
                    while True:
                        chunk = f.read(4096)
                        if not chunk:
                            break
                        s.sendall(chunk)
            self.set_status("File sent.")
            self.add_history_record("Send", os.path.basename(path), "Success")
            messagebox.showinfo("Done", f"Sent file:\n{path}\nto {ip}:{port}")
        except Exception as e:
            self.set_status("Error")
            self.add_history_record("Send", os.path.basename(path), f"Error: {str(e)}")
            messagebox.showerror("Error", str(e))

    def start_server(self):
        if self.server_thread and self.server_thread.is_alive():
            messagebox.showerror("Error", "Server already running.")
            return
        try:
            port = int(self.recv_port_var.get())
        except ValueError:
            messagebox.showerror("Error", "Invalid port number")
            return
        outdir = self.recv_dir_var.get()
        os.makedirs(outdir, exist_ok=True)
        self.server_stop_flag = False
        self.set_status(f"Server listening on port {port}...")
        self.server_status_var.set(f"Server running on port {port}")
        self.start_server_btn.config(state=tk.DISABLED)
        self.stop_server_btn.config(state=tk.NORMAL)
        self.server_thread = threading.Thread(target=self.server_loop, args=(port, outdir), daemon=True)
        self.server_thread.start()

    def stop_server(self):
        self.server_stop_flag = True
        self.set_status("Stopping server...")
        self.server_status_var.set("Server not running")
        self.start_server_btn.config(state=tk.NORMAL)
        self.stop_server_btn.config(state=tk.DISABLED)

    def server_loop(self, port, outdir):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("0.0.0.0", port))
                s.listen(1)
                while not self.server_stop_flag:
                    s.settimeout(1.0)
                    try:
                        conn, addr = s.accept()
                    except socket.timeout:
                        continue
                    self.set_status(f"Connection from {addr}")
                    threading.Thread(target=self.handle_client, args=(conn, outdir), daemon=True).start()
        except Exception as e:
            self.set_status("Error")
            messagebox.showerror("Error", str(e))
        self.set_status("Server stopped.")

    def handle_client(self, conn, outdir):
        with conn:
            # read filename length
            data = conn.recv(4)
            if len(data) < 4:
                return
            name_len = struct.unpack(">I", data)[0]
            filename = conn.recv(name_len).decode("utf-8")
            filesize = struct.unpack(">Q", conn.recv(8))[0]
            out_path = os.path.join(outdir, filename)
            with open(out_path, "wb") as f:
                received = 0
                while received < filesize:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    f.write(chunk)
                    received += len(chunk)
            self.set_status(f"Received file: {out_path}")
            self.add_history_record("Receive", os.path.basename(out_path), "Success")
            messagebox.showinfo("Received", f"Encrypted file saved:\n{out_path}")

if __name__ == "__main__":
    app = ModernFileProtectApp()
    app.mainloop()