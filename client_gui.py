import socket
import threading
import customtkinter as ctk
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes

# Configuration
ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")

class ClientGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Hybrid Encryption - Client (Modern)")
        self.geometry("600x650")

        # Layout
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Header
        self.header_frame = ctk.CTkFrame(self)
        self.header_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        self.title_label = ctk.CTkLabel(self.header_frame, text="Secure Client Node", font=ctk.CTkFont(size=20, weight="bold"))
        self.title_label.pack(pady=10)

        self.status_label = ctk.CTkLabel(self.header_frame, text="Status: Disconnected", text_color="gray")
        self.status_label.pack(pady=(0, 10))

        # Controls
        self.control_frame = ctk.CTkFrame(self)
        self.control_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")

        # Server IP Input
        self.ip_frame = ctk.CTkFrame(self.control_frame, fg_color="transparent")
        self.ip_frame.pack(pady=(10, 0), padx=20, fill="x")
        
        self.ip_label = ctk.CTkLabel(self.ip_frame, text="Server IP:")
        self.ip_label.pack(side="left", padx=(0, 10))
        
        self.ip_entry = ctk.CTkEntry(self.ip_frame, placeholder_text="127.0.0.1")
        self.ip_entry.pack(side="left", fill="x", expand=True)
        self.ip_entry.insert(0, "127.0.0.1")
        
        self.connect_btn = ctk.CTkButton(self.control_frame, text="Connect to Server", command=self.start_connection_thread, fg_color="blue")
        self.connect_btn.pack(pady=10, padx=20, fill="x")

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

        self.msg_entry = ctk.CTkEntry(self.chat_frame, placeholder_text="Type message to server...")
        self.msg_entry.grid(row=0, column=0, padx=(10, 5), pady=10, sticky="ew")
        
        self.send_btn = ctk.CTkButton(self.chat_frame, text="Encrypt & Send", command=self.send_message, state='disabled')
        self.send_btn.grid(row=0, column=1, padx=(5, 10), pady=10)

        self.client_socket = None
        self.session_key = None
        self.running = False

    def log(self, message):
        self.log_area.configure(state='normal')
        self.log_area.insert("end", message + "\n")
        self.log_area.see("end")
        self.log_area.configure(state='disabled')

    def start_connection_thread(self):
        if not self.running:
            self.running = True
            thread = threading.Thread(target=self.connect_to_server)
            thread.daemon = True
            thread.start()

    def connect_to_server(self):
        try:
            target_ip = self.ip_entry.get().strip() or "127.0.0.1"
            self.log(f"[Network] Connecting to {target_ip}:65432...")
            self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client_socket.connect((target_ip, 65432))
            
            self.log("[Protocol] Receiving RSA Public Key...")
            server_public_key_pem = self.client_socket.recv(2048)
            server_public_key = RSA.import_key(server_public_key_pem)
            
            self.log("[Protocol] Generating AES Session Key...")
            self.session_key = get_random_bytes(16)
            
            self.log("[Protocol] Sending Encrypted AES Key...")
            cipher_rsa = PKCS1_OAEP.new(server_public_key)
            enc_session_key = cipher_rsa.encrypt(self.session_key)
            self.client_socket.sendall(enc_session_key)
            
            self.status_label.configure(text="Status: Connected Securely", text_color="green")
            self.connect_btn.configure(state='disabled', text="Connected", fg_color="green")
            self.send_btn.configure(state='normal')
            
            self.receive_loop()
            
        except Exception as e:
            self.log(f"Connection Error: {e}")
            self.running = False
            self.client_socket = None
            self.connect_btn.configure(state='normal', text="Retry Connection")

    def receive_loop(self):
        self.log("[System] Secure Channel Ready.")
        while self.running:
            try:
                data = self.client_socket.recv(4096)
                if not data: break
                nonce, tag, ciphertext = data[:16], data[16:32], data[32:]
                cipher_aes = AES.new(self.session_key, AES.MODE_EAX, nonce)
                msg = cipher_aes.decrypt_and_verify(ciphertext, tag).decode('utf-8')
                self.log(f"Server > {msg}")
            except:
                break
        self.cleanup()

    def send_message(self):
        msg = self.msg_entry.get()
        if not msg or not self.session_key: return
        try:
            cipher = AES.new(self.session_key, AES.MODE_EAX)
            ct, tag = cipher.encrypt_and_digest(msg.encode('utf-8'))
            self.client_socket.sendall(cipher.nonce + tag + ct)
            self.log(f"Me > {msg}")
            self.msg_entry.delete(0, "end")
        except Exception as e:
            self.log(f"Send Error: {e}")

    def cleanup(self):
        self.running = False
        if self.client_socket: self.client_socket.close()
        self.connect_btn.configure(state='normal', text="Connect to Server", fg_color="blue")
        self.send_btn.configure(state='disabled')
        self.status_label.configure(text="Status: Disconnected", text_color="gray")

if __name__ == "__main__":
    app = ClientGUI()
    app.mainloop()
