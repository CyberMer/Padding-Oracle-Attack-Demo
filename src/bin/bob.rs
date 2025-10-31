use clap::Parser;
use padding_oracle::aes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedMessage {
    ciphertext: Vec<u8>,
    iv: Vec<u8>,
    sender: String,
    message: String,
    timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PaddingValidationRequest {
    ciphertext: Vec<u8>,
    iv: Vec<u8>,
    session_id: String,
}

#[derive(Parser)]
#[command(name = "bob")]
#[command(about = "Bob - Vulnerable message server")]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    listen_address: String,
    
    #[arg(short, long, help = "Shared encryption key (hex)")]
    key: Option<String>,
    
    #[arg(long, help = "Enable verbose logging")]
    verbose: bool,
}

struct Bob {
    shared_key: Vec<u8>,
    verbose: bool,
}

impl Bob {
    fn new(key: Option<String>, verbose: bool) -> Self {
        let shared_key = match key {
            Some(hex_key) => {
                hex::decode(hex_key).unwrap_or_else(|_| {
                    println!("❌ Invalid hex key, generating random key");
                    aes::generate_random_bytes(16)
                })
            }
            None => aes::generate_random_bytes(16),
        };
        
        Bob { shared_key, verbose }
    }

    /// Bob's vulnerable padding oracle - returns true/false based on padding validity
    fn padding_oracle(&self, ciphertext: &[u8], iv: &[u8]) -> bool {
        let plaintext = aes::aes_cbc_decrypt(ciphertext, &self.shared_key, iv);
        match aes::validate_padding(plaintext) {
            Ok(_) => true,
            Err(_) => false,
        }
    }

    async fn handle_message(&self, encrypted_msg: EncryptedMessage) -> String {
        println!("👨 Bob received encrypted message from {}", encrypted_msg.sender);
        
        if self.verbose {
            println!("   📊 Ciphertext: {} bytes", encrypted_msg.ciphertext.len());
            println!("   🆔 IV: {:02x?}", &encrypted_msg.iv[..8]);
        }
        
        let plaintext = aes::aes_cbc_decrypt(
            &encrypted_msg.ciphertext,
            &self.shared_key,
            &encrypted_msg.iv,
        );
        
        // This is the vulnerable part - Bob reveals padding validation results!
        match aes::validate_padding(plaintext) {
            Ok(decrypted) => {
                println!("   ✅ Message validation: SUCCESS");
                println!("   📨 Decrypted message: '{}'", decrypted);
                "Message received and validated successfully!".to_string()
            }
            Err(_) => {
                println!("   ❌ Message validation: FAILED (invalid padding)");
                "Message validation failed - invalid padding".to_string()
            }
        }
    }

    async fn handle_padding_validation(&self, req: PaddingValidationRequest) -> String {
        if self.verbose {
            println!("🔍 Padding validation request for session: {}", req.session_id);
        }
        
        let is_valid = self.padding_oracle(&req.ciphertext, &req.iv);
        
        if self.verbose {
            println!("   📋 Padding validation result: {}", if is_valid { "VALID" } else { "INVALID" });
        }
        
        if is_valid {
            "VALID_PADDING".to_string()
        } else {
            "INVALID_PADDING".to_string()
        }
    }

    async fn handle_client(&self, mut stream: TcpStream, client_addr: std::net::SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        println!("🔗 New connection from {}", client_addr);
        
        loop {
            // Read message length
            let mut len_bytes = [0u8; 4];
            match stream.read_exact(&mut len_bytes).await {
                Ok(_) => {},
                Err(_) => {
                    println!("👋 Client {} disconnected", client_addr);
                    break;
                }
            }
            
            let message_len = u32::from_be_bytes(len_bytes) as usize;
            if message_len > 1024 * 1024 { // 1MB limit
                println!("❌ Message too large from {}", client_addr);
                break;
            }
            
            // Read message data
            let mut message_data = vec![0u8; message_len];
            stream.read_exact(&mut message_data).await?;
            
            // Try to parse as different message types
            let response = if let Ok(encrypted_msg) = serde_json::from_slice::<EncryptedMessage>(&message_data) {
                self.handle_message(encrypted_msg).await
            } else if let Ok(validation_req) = serde_json::from_slice::<PaddingValidationRequest>(&message_data) {
                self.handle_padding_validation(validation_req).await
            } else {
                println!("❌ Unknown message format from {}", client_addr);
                "Unknown message format".to_string()
            };
            
            // Send response
            let response_data = response.as_bytes();
            let response_len = response_data.len() as u32;
            
            stream.write_all(&response_len.to_be_bytes()).await?;
            stream.write_all(response_data).await?;
        }
        
        Ok(())
    }

    async fn run_server(&self, listen_addr: &str) -> Result<(), Box<dyn std::error::Error>> {
        println!("=== BOB'S VULNERABLE MESSAGE SERVER ===");
        println!("👨 Bob starting secure message server...");
        println!("🔑 Shared key: {}", hex::encode(&self.shared_key));
        println!("🔓 VULNERABILITY: Server exposes padding validation results!");
        println!("🎯 Listening on: {}", listen_addr);
        println!("⚠️  WARNING: This server is vulnerable to padding oracle attacks!");
        println!();
        
        let listener = TcpListener::bind(listen_addr).await?;
        
        loop {
            let (stream, client_addr) = listener.accept().await?;
            
            let bob_clone = Bob {
                shared_key: self.shared_key.clone(),
                verbose: self.verbose,
            };
            
            tokio::spawn(async move {
                if let Err(e) = bob_clone.handle_client(stream, client_addr).await {
                    println!("❌ Error handling client {}: {}", client_addr, e);
                }
            });
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    
    println!("🚀 Starting Bob's vulnerable message server...");
    
    if let Some(ref key) = args.key {
        println!("🔑 Using provided key: {}", key);
    } else {
        println!("🔑 Generating new random key...");
    }
    
    let bob = Bob::new(args.key, args.verbose);
    bob.run_server(&args.listen_address).await?;
    
    Ok(())
}