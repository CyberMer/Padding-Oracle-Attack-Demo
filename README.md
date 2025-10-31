# Padding Oracle Attack Demonstration

A practical implementation of padding oracle attacks against AES-CBC encryption, demonstrating both standalone attacks and Man-in-the-Middle (MITM) network interception scenarios.

## Overview

This tool demonstrates how padding oracle vulnerabilities can be exploited to decrypt encrypted messages without knowing the encryption key. It includes:

- **Alice**: Legitimate messaging client
- **Bob**: Vulnerable server that leaks padding validation results 
- **Eve**: Attacker with padding oracle exploit capabilities
- **Eve Sniffer**: MITM proxy that automatically intercepts and attacks network traffic

## Quick Start

### 1. Basic Attack (Direct)
```bash
# Terminal 1: Start vulnerable server
cargo run --bin bob -- --key 0123456789abcdef0123456789abcdef

# Terminal 2: Run attack with known ciphertext
cargo run --bin eve -- --ciphertext <hex> --iv <hex> --bob-address 127.0.0.1:8080
```

### 2. MITM Attack (Realistic)
```bash
# Terminal 1: Start vulnerable server  
cargo run --bin bob -- --key 0123456789abcdef0123456789abcdef

# Terminal 2: Start MITM proxy
cargo run --bin eve_sniffer -- --alice-port 127.0.0.1:8081 --bob-address 127.0.0.1:8080 --verbose

# Terminal 3: Connect Alice through proxy
cargo run --bin alice -- --bob-address 127.0.0.1:8081 --key 0123456789abcdef0123456789abcdef
```

## How It Works

1. **Alice** encrypts messages using AES-CBC with PKCS#7 padding
2. **Bob** validates padding and returns "VALID_PADDING" or "INVALID_PADDING" 
3. **Eve** exploits this oracle to decrypt messages byte-by-byte (~4096 queries per 48-byte message)
4. **Eve Sniffer** positions herself between Alice and Bob, automatically attacking intercepted traffic

https://github.com/user-attachments/assets/603449c5-10ab-4ae4-b597-17fbdfb82301

*Live demonstration of the complete MITM padding oracle attack showing real-time message interception and decryption*


## Attack Results

The attack successfully decrypts encrypted messages, revealing content like:
```
 Decrypted message: 'From: Alice
To: Bob  
Message: hello'
```
## Requirements

- Rust toolchain
- Dependencies: `tokio`, `serde`, `clap`, `hex`, `rand`