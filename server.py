import socket
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP

def start_server():
    # 1. Generate RSA Keys
    print("[Server] Generating RSA Keys...")
    key = RSA.generate(2048)
    private_key = key
    public_key = key.publickey()
    
    # 2. Setup Socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    host = '127.0.0.1'
    port = 65432
    server_socket.bind((host, port))
    server_socket.listen(1)
    
    print(f"[Server] Listening on {host}:{port}...")
    conn, addr = server_socket.accept()
    print(f"[Server] Connected by {addr}")
    
    try:
        # 3. Send Public Key to Client
        print("[Server] Sending Public Key to Client...")
        conn.sendall(public_key.export_key())
        
        # 4. Receive Encrypted AES Key
        print("[Server] Waiting for Encrypted AES Key...")
        enc_session_key = conn.recv(256) # RSA 2048 encrypts to 256 bytes
        
        # 5. Decrypt AES Key
        cipher_rsa = PKCS1_OAEP.new(private_key)
        session_key = cipher_rsa.decrypt(enc_session_key)
        print(f"[Server] AES Key Decrypted: {session_key.hex()}")
        
        # 6. Receive Encrypted Data
        # We expect Nonce (16 bytes), Tag (16 bytes), and Ciphertext (variable)
        # For simplicity in this demo, we'll receive everything and split
        # In a real app, you might send lengths first
        print("[Server] Waiting for Encrypted Data...")
        data = conn.recv(1024)
        
        nonce = data[:16]
        tag = data[16:32]
        ciphertext = data[32:]
        
        # 7. Decrypt Data using AES
        cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce)
        decrypted_data = cipher_aes.decrypt_and_verify(ciphertext, tag)
        
        print(f"[Server] Message Decrypted: {decrypted_data.decode('utf-8')}")
        
    except Exception as e:
        print(f"[Server] Error: {e}")
    finally:
        conn.close()
        server_socket.close()

if __name__ == "__main__":
    start_server()
