# Hybrid-Encryption-System
# Abstract for Project Report: Hybrid Encryption Secure Chat System

**Introduction**
The server explored in this project is a specialized **Secure Communication Node** designed to facilitate encrypted real-time messaging over TCP/IP networks. It functions as the central authority in a client-server architecture, implementing a **Hybrid Encryption Protocol** that combines the robust key exchange capabilities of **Asymmetric Encryption (RSA)** with the computational efficiency of **Symmetric Encryption (AES)**. This server is critical for applications requiring high confidentiality and data integrity, such as secure corporate messaging, confidential support systems, or private intra-network communication. The motivation for exploring this server architecture lies in addressing the fundamental challenge of secure key distribution over insecure channels while maintaining low-latency performance for user interactions. By leveraging this hybrid approach, the system resolves the "Key Exchange Problem" without sacrificing the speed required for instant messaging.

**Required Environment**
To deploy and explore this server, the following environment is required:
*   **Hardware**: A standard PC or Laptop with Network Interface Card (NIC) capability (supporting WiFi or Ethernet).
*   **Operating System**: Cross-platform compatibility (Windows, Linux, or macOS) capable of running Python.
*   **Software Environment**: Python 3.x installed.
*   **Dependencies**: 
    *   `pycryptodome` library for cryptographic primitives (RSA key generation, AES-EAX mode).
    *   `customtkinter` library for the modern Graphical User Interface (GUI).
*   **Network Setup**: A Local Area Network (LAN) or localhost (loopback) environment. The server listens on port `65432` by default, requiring this port to be open on the host's firewall / valid routing if accessing across devices.

**Key Findings and Outcomes**
The study and implementation of this secure server successfully demonstrated the viability of hybrid cryptosystems for desktop applications. Key findings include:
1.  **Secure Key Exchange**: The server effectively generated 2048-bit RSA keys and securely received the AES session key from the client, ensuring that the symmetric key was never exposed in cleartext.
2.  **Integrity & Confidentiality**: The implementation of AES in EAX mode provided authenticated encryption, allowing the system to detect any tampering of messages during transit (integrity) while keeping the content unreadable to eavesdroppers (confidentiality).
3.  **Usability**: The integration of a GUI with the underlying cryptographic logic proved that complex security protocols can be abstracted away from the end-user, providing a seamless "connect-and-chat" experience without requiring user knowledge of keys or ciphers.
