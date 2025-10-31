use clap::Parser;
use padding_oracle::aes;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedMessage {
    ciphertext: Vec<u8>,
    iv: Vec<u8>,
    sender: String,
    message: String,
    timestamp: u64,
}

#[derive(Parser)]
#[command(name = "alice")]
#[command(about = "Alice - Secure messaging client")]
struct Args {
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    bob_address: String,
    
    #[arg(short, long, help = "Shared encryption key (hex)")]
    key: Option<String>,
}

struct Alice {
    shared_key: Vec<u8>,
}

impl Alice {
    fn new(key: Option<String>) -> Self {
        let shared_key = match key {
            Some(hex_key) => {
                hex::decode(hex_key).unwrap_or_else(|_| {
                    println!("❌ Invalid hex key, generating random key");
                    aes::generate_random_bytes(16)
                })
            }
            None => aes::generate_random_bytes(16),
        };
        
        Alice { shared_key }
    }

    async fn send_message(&self, message: &str, bob_addr: &str) -> Result<(), Box<dyn std::error::Error>> {
        let iv = aes::generate_random_bytes(16);
        let plaintext = format!("From: Alice\nTo: Bob\nMessage: {}", message);
        
        println!("🔐 Encrypting message: '{}'", message);
        
        let ciphertext = aes::aes_cbc_encrypt(
            plaintext.as_bytes(),
            &self.shared_key,
            &iv,
        );

        let encrypted_msg = EncryptedMessage {
            ciphertext,
            iv,
            sender: "Alice".to_string(),
            message: message.to_string(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        };

        // Connect to Bob's server
        println!("📡 Connecting to Bob at {}...", bob_addr);
        let mut stream = TcpStream::connect(bob_addr).await?;
        
        // Send the encrypted message
        let message_data = serde_json::to_vec(&encrypted_msg)?;
        let message_len = message_data.len() as u32;
        
        // Send length first, then data
        stream.write_all(&message_len.to_be_bytes()).await?;
        stream.write_all(&message_data).await?;
        
        // Read response
        let mut response_len_bytes = [0u8; 4];
        stream.read_exact(&mut response_len_bytes).await?;
        let response_len = u32::from_be_bytes(response_len_bytes) as usize;
        
        let mut response_data = vec![0u8; response_len];
        stream.read_exact(&mut response_data).await?;
        
        let response: String = String::from_utf8(response_data)?;
        println!("📨 Bob's response: {}", response);
        
        Ok(())
    }

    async fn run_interactive(&self, bob_addr: &str) -> Result<(), Box<dyn std::error::Error>> {
        println!("=== ALICE'S SECURE MESSAGING CLIENT ===");
        println!("👩 Alice is ready to send encrypted messages to Bob");
        println!("🔑 Shared key: {}", hex::encode(&self.shared_key));
        println!("🎯 Bob's address: {}", bob_addr);
        println!("💬 Enter messages to send (type 'quit' to exit):");
        println!();

        loop {
            print!("Alice> ");
            io::stdout().flush()?;
            
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let message = input.trim();

            if message == "quit" {
                println!("👋 Alice disconnecting...");
                break;
            }

            if !message.is_empty() {
                match self.send_message(message, bob_addr).await {
                    Ok(_) => println!("   ✅ Message sent successfully!\n"),
                    Err(e) => println!("   ❌ Failed to send message: {}\n", e),
                }
            }
        }

        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    
    println!("🚀 Starting Alice's secure messaging client...");
    
    if let Some(ref key) = args.key {
        println!("🔑 Using provided key: {}", key);
    } else {
        println!("🔑 Generating new random key...");
    }
    
    let alice = Alice::new(args.key);
    alice.run_interactive(&args.bob_address).await?;
    
    Ok(())
}