import socket
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes

def start_client():
    host = '127.0.0.1'
    port = 65432
    
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    try:
        print("[Client] Connecting to server...")
        client_socket.connect((host, port))
        
        # 1. Receive Public Key
        print("[Client] Receiving Public Key...")
        server_public_key_pem = client_socket.recv(2048)
        server_public_key = RSA.import_key(server_public_key_pem)
        
        # 2. Generate AES Session Key
        print("[Client] Generating AES Session Key...")
        session_key = get_random_bytes(16) # 128 bit
        
        # 3. Encrypt AES Key with RSA Public Key
        print("[Client] Encrypting AES Key...")
        cipher_rsa = PKCS1_OAEP.new(server_public_key)
        enc_session_key = cipher_rsa.encrypt(session_key)
        
        # 4. Send Encrypted AES Key
        print("[Client] Sending Encrypted AES Key...")
        client_socket.sendall(enc_session_key)
        
        # 5. Encrypt Data
        message = "Hello Server, this is a secure message from Client!"
        print(f"[Client] Encrypting message: '{message}'")
        
        cipher_aes = AES.new(session_key, AES.MODE_EAX)
        ciphertext, tag = cipher_aes.encrypt_and_digest(message.encode('utf-8'))
        
        # Send Nonce + Tag + Ciphertext
        client_socket.sendall(cipher_aes.nonce + tag + ciphertext)
        print("[Client] Encrypted Data Sent.")
        
    except Exception as e:
        print(f"[Client] Error: {e}")
    finally:
        client_socket.close()

if __name__ == "__main__":
    start_client()
