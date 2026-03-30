import socket
import threading
import customtkinter as ctk
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP

# Configuration
ctk.set_appearance_mode("System")  # Modes: "System" (standard), "Dark", "Light"
ctk.set_default_color_theme("blue")  # Themes: "blue" (standard), "green", "dark-blue"

def get_local_ip():
    try:
        # Connect to a public DNS to get the preferred local IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

class ServerGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Hybrid Encryption - Server (Modern)")
        self.geometry("600x650")

        # Layout Configuration
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1) # Log area expands

        # Header
        self.header_frame = ctk.CTkFrame(self)
        self.header_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        self.title_label = ctk.CTkLabel(self.header_frame, text="Secure Server Node", font=ctk.CTkFont(size=20, weight="bold"))
        self.title_label.pack(pady=10)

        self.local_ip = get_local_ip()
        self.ip_label = ctk.CTkLabel(self.header_frame, text=f"Server IP: {self.local_ip}", font=ctk.CTkFont(size=14, weight="bold"), text_color="cyan")
        self.ip_label.pack(pady=(0, 5))

        self.status_label = ctk.CTkLabel(self.header_frame, text="Status: Idle", text_color="gray")
        self.status_label.pack(pady=(0, 10))

        # Controls
        self.control_frame = ctk.CTkFrame(self)
        self.control_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        
        self.start_btn = ctk.CTkButton(self.control_frame, text="Start Server", command=self.start_server_thread, fg_color="green", hover_color="darkgreen")
        self.start_btn.pack(pady=10, padx=20, fill="x")

        # Logs
        self.log_label = ctk.CTkLabel(self, text="Encrypted Communication Logs:", font=ctk.CTkFont(size=14))
        self.log_label.grid(row=2, column=0, padx=20, pady=(10, 0), sticky="w")
        
        self.log_area = ctk.CTkTextbox(self, width=500, height=200)
        self.log_area.grid(row=3, column=0, padx=20, pady=(5, 10), sticky="nsew")
        self.log_area.configure(state='disabled')

        # Chat Input
        self.chat_frame = ctk.CTkFrame(self)
        self.chat_frame.grid(row=4, column=0, padx=20, pady=20, sticky="ew")
        self.chat_frame.grid_columnconfigure(0, weight=1)

        self.msg_entry = ctk.CTkEntry(self.chat_frame, placeholder_text="Type message to client...")
        self.msg_entry.grid(row=0, column=0, padx=(10, 5), pady=10, sticky="ew")
        
        self.send_btn = ctk.CTkButton(self.chat_frame, text="Encrypt & Send", command=self.send_message, state='disabled')
        self.send_btn.grid(row=0, column=1, padx=(5, 10), pady=10)

        self.server_socket = None
        self.conn = None
        self.session_key = None
        self.running = False

    def log(self, message):
        self.log_area.configure(state='normal')
        self.log_area.insert("end", message + "\n")
        self.log_area.see("end")
        self.log_area.configure(state='disabled')

    def start_server_thread(self):
        if not self.running:
            self.running = True
            self.start_btn.configure(state='disabled', text="Server Running...")
            thread = threading.Thread(target=self.run_server)
            thread.daemon = True
            thread.start()

    def run_server(self):
        try:
            self.log("[System] Generating RSA Keys (2048 bit)...")
            key = RSA.generate(2048)
            private_key = key
            public_key = key.publickey()
            
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # Bind to 0.0.0.0 to allow connections from other machines
            host = '0.0.0.0'
            port = 65432
            self.server_socket.bind((host, port))
            self.server_socket.listen(1)
            
            self.log(f"[Network] Listening on {host}:{port}...")
            self.status_label.configure(text=f"Status: Listening on {self.local_ip}:{port}...", text_color="orange")
            
            self.conn, addr = self.server_socket.accept()
            self.log(f"[Network] Connection Accepted: {addr}")
            self.status_label.configure(text="Status: Secure Connection Established", text_color="green")
            
            self.log("[Protocol] Sending RSA Public Key...")
            self.conn.sendall(public_key.export_key())
            
            self.log("[Protocol] Waiting for AES Session Key...")
            enc_session_key = self.conn.recv(256)
            
            cipher_rsa = PKCS1_OAEP.new(private_key)
            self.session_key = cipher_rsa.decrypt(enc_session_key)
            self.log(f"[Secret] AES Key Decrypted: {self.session_key.hex()[:10]}...")
            
            self.send_btn.configure(state='normal')
            self.receive_loop()
            
        except Exception as e:
            self.log(f"Error: {e}")
            self.cleanup()

    def receive_loop(self):
        self.log("[System] Secure Channel Ready.")
        while self.running:
            try:
                data = self.conn.recv(4096)
                if not data:
                    break
                nonce, tag, ciphertext = data[:16], data[16:32], data[32:]
                cipher_aes = AES.new(self.session_key, AES.MODE_EAX, nonce)
                msg = cipher_aes.decrypt_and_verify(ciphertext, tag).decode('utf-8')
                self.log(f"Client > {msg}")
            except:
                break
        self.cleanup()

    def send_message(self):
        msg = self.msg_entry.get()
        if not msg or not self.session_key: return
        try:
            cipher = AES.new(self.session_key, AES.MODE_EAX)
            ct, tag = cipher.encrypt_and_digest(msg.encode('utf-8'))
            self.conn.sendall(cipher.nonce + tag + ct)
            self.log(f"Me > {msg}")
            self.msg_entry.delete(0, "end")
        except Exception as e:
            self.log(f"Send Error: {e}")

    def cleanup(self):
        self.running = False
        if self.conn: self.conn.close()
        if self.server_socket: self.server_socket.close()
        self.start_btn.configure(state='normal', text="Start Server")
        self.send_btn.configure(state='disabled')
        self.status_label.configure(text="Status: Disconnected", text_color="red")

if __name__ == "__main__":
    app = ServerGUI()
    app.mainloop()
